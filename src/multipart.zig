//! Bounded `multipart/form-data` parser built directly on `Walker` and `headers`.
//!
//! Parses an HTTP `Content-Type: multipart/form-data; boundary=...` header and raw request body
//! into owned `Field` entries (supporting both text form fields, repeated keys like
//! `timestamp_granularities[]`, and binary file uploads with `filename` and `content_type`).
const std = @import("std");
const walker_mod = @import("walker.zig");
const headers_mod = @import("headers.zig");

pub const Field = struct {
    name: []u8,
    filename: ?[]u8 = null,
    content_type: ?[]u8 = null,
    data: []u8,

    pub fn deinit(self: *Field, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.filename) |f| allocator.free(f);
        if (self.content_type) |ct| allocator.free(ct);
        allocator.free(self.data);
    }
};

pub const ParseOptions = struct {
    max_parts: u32 = 128,
    max_field_bytes: usize = 64 * 1024 * 1024,
    max_total_bytes: usize = 128 * 1024 * 1024,
};

pub const FormData = struct {
    fields: []Field,

    pub fn deinit(self: *FormData, allocator: std.mem.Allocator) void {
        for (self.fields) |*f| f.deinit(allocator);
        allocator.free(self.fields);
    }

    /// Return the first field matching `name` (exact match).
    pub fn get(self: *const FormData, name: []const u8) ?*const Field {
        for (self.fields) |*f| {
            if (std.mem.eql(u8, f.name, name)) return f;
        }
        return null;
    }

    /// Return the string value of the first field matching `name`.
    pub fn getText(self: *const FormData, name: []const u8) ?[]const u8 {
        const f = self.get(name) orelse return null;
        return f.data;
    }

    /// Collect all values for a repeated field name (e.g. `timestamp_granularities[]`).
    pub fn getAll(self: *const FormData, allocator: std.mem.Allocator, name: []const u8) ![][]const u8 {
        var list: std.ArrayList([]const u8) = .empty;
        errdefer list.deinit(allocator);
        for (self.fields) |*f| {
            if (std.mem.eql(u8, f.name, name)) {
                try list.append(allocator, f.data);
            }
        }
        return list.toOwnedSlice(allocator);
    }
};

pub const Error = error{
    InvalidContentType,
    NotMultipartFormData,
    BodyTooLarge,
    TooManyParts,
    OutOfMemory,
};

const Collector = struct {
    allocator: std.mem.Allocator,
    opts: ParseOptions,
    fields: std.ArrayList(Field) = .empty,
    cur_name: ?[]u8 = null,
    cur_filename: ?[]u8 = null,
    cur_ct: ?[]u8 = null,
    cur_data: std.ArrayList(u8) = .empty,
    in_leaf: bool = false,
    total_bytes: usize = 0,
    err: ?Error = null,

    fn deinit(self: *Collector) void {
        for (self.fields.items) |*f| f.deinit(self.allocator);
        self.fields.deinit(self.allocator);
        self.clearCurrent();
        self.cur_data.deinit(self.allocator);
    }

    fn clearCurrent(self: *Collector) void {
        if (self.cur_name) |n| self.allocator.free(n);
        if (self.cur_filename) |f| self.allocator.free(f);
        if (self.cur_ct) |ct| self.allocator.free(ct);
        self.cur_name = null;
        self.cur_filename = null;
        self.cur_ct = null;
        self.cur_data.clearRetainingCapacity();
        self.in_leaf = false;
    }

    fn fail(self: *Collector, e: Error) walker_mod.Sink.Error {
        if (self.err == null) self.err = e;
        return error.Aborted;
    }

    pub fn onEvent(self: *Collector, event: walker_mod.Event) walker_mod.Sink.Error!void {
        switch (event) {
            .part_begin => |part| {
                if (part.depth == 0 or part.kind != .leaf) return;
                if (self.fields.items.len >= self.opts.max_parts) return self.fail(error.TooManyParts);
                self.clearCurrent();

                const cd_raw = part.headers.get("Content-Disposition") orelse return;
                const disp = headers_mod.Disposition.parse(cd_raw);
                const name_param = headers_mod.findParam(disp.params, "name") orelse return;

                var unq_buf: [512]u8 = undefined;
                const name_val = headers_mod.unquote(name_param.value, &unq_buf);
                self.cur_name = self.allocator.dupe(u8, name_val) catch return self.fail(error.OutOfMemory);

                if (part.filename) |fn_val| {
                    self.cur_filename = self.allocator.dupe(u8, fn_val) catch return self.fail(error.OutOfMemory);
                } else if (headers_mod.findParam(disp.params, "filename")) |fp| {
                    var fn_buf: [512]u8 = undefined;
                    const unq_fn = headers_mod.unquote(fp.value, &fn_buf);
                    self.cur_filename = self.allocator.dupe(u8, unq_fn) catch return self.fail(error.OutOfMemory);
                }

                if (part.headers.get("Content-Type")) |ct_raw| {
                    self.cur_ct = self.allocator.dupe(u8, ct_raw) catch return self.fail(error.OutOfMemory);
                }
                self.in_leaf = true;
            },
            .body => |b| {
                if (!self.in_leaf or b.region != .content or b.raw) return;
                if (self.cur_data.items.len + b.bytes.len > self.opts.max_field_bytes or
                    self.total_bytes + b.bytes.len > self.opts.max_total_bytes)
                {
                    return self.fail(error.BodyTooLarge);
                }
                self.cur_data.appendSlice(self.allocator, b.bytes) catch return self.fail(error.OutOfMemory);
                self.total_bytes += b.bytes.len;
            },
            .part_end => |pe| {
                if (!self.in_leaf or pe.part.depth == 0 or pe.part.kind != .leaf) return;
                const name = self.cur_name orelse {
                    self.clearCurrent();
                    return;
                };
                const owned_data = self.allocator.dupe(u8, self.cur_data.items) catch return self.fail(error.OutOfMemory);
                self.fields.append(self.allocator, .{
                    .name = name,
                    .filename = self.cur_filename,
                    .content_type = self.cur_ct,
                    .data = owned_data,
                }) catch {
                    self.allocator.free(owned_data);
                    return self.fail(error.OutOfMemory);
                };
                self.cur_name = null;
                self.cur_filename = null;
                self.cur_ct = null;
                self.cur_data.clearRetainingCapacity();
                self.in_leaf = false;
            },
            .diagnostic => {},
        }
    }
};

/// Parse an HTTP `multipart/form-data` payload using the request's `Content-Type` header.
pub fn parseFormData(
    allocator: std.mem.Allocator,
    content_type_header: []const u8,
    body: []const u8,
    opts: ParseOptions,
) Error!FormData {
    const ct = headers_mod.ContentType.parse(content_type_header) catch return error.InvalidContentType;
    if (!ct.is("multipart", "form-data") or ct.boundary == null) return error.NotMultipartFormData;
    if (body.len > opts.max_total_bytes + 64 * 1024) return error.BodyTooLarge;

    const scratch = allocator.alloc(u8, 64 * 1024) catch return error.OutOfMemory;
    defer allocator.free(scratch);

    var collector: Collector = .{ .allocator = allocator, .opts = opts };
    errdefer collector.deinit();

    var w = walker_mod.Walker.init(scratch, walker_mod.Sink.init(&collector), .{
        .max_depth = 4,
        .max_parts = opts.max_parts + 2,
    });

    const feed_ok = blk: {
        w.feed("Content-Type: ") catch break :blk false;
        w.feed(content_type_header) catch break :blk false;
        w.feed("\r\n\r\n") catch break :blk false;
        w.feed(body) catch break :blk false;
        w.finish() catch break :blk false;
        break :blk true;
    };
    if (!feed_ok) {
        if (collector.err) |e| return e;
        return error.InvalidContentType;
    }

    const owned = collector.fields.toOwnedSlice(allocator) catch return error.OutOfMemory;
    collector.clearCurrent();
    collector.cur_data.deinit(allocator);
    return .{ .fields = owned };
}

test "parseFormData extracts OpenAI-style audio upload and repeated fields" {
    const a = std.testing.allocator;
    const ct = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW";
    const body =
        "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"file\"; filename=\"speech.wav\"\r\n" ++
        "Content-Type: audio/wav\r\n\r\n" ++
        "RIFF\x00\x01\x02\x03WAVE" ++
        "\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"model\"\r\n\r\n" ++
        "whisper-large-v3-turbo" ++
        "\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"timestamp_granularities[]\"\r\n\r\n" ++
        "word" ++
        "\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" ++
        "Content-Disposition: form-data; name=\"timestamp_granularities[]\"\r\n\r\n" ++
        "segment" ++
        "\r\n------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n";

    var form = try parseFormData(a, ct, body, .{});
    defer form.deinit(a);

    const file = form.get("file").?;
    try std.testing.expectEqualStrings("speech.wav", file.filename.?);
    try std.testing.expectEqualStrings("audio/wav", file.content_type.?);
    try std.testing.expectEqualSlices(u8, "RIFF\x00\x01\x02\x03WAVE", file.data);
    try std.testing.expectEqualStrings("whisper-large-v3-turbo", form.getText("model").?);

    const grans = try form.getAll(a, "timestamp_granularities[]");
    defer a.free(grans);
    try std.testing.expectEqual(@as(usize, 2), grans.len);
    try std.testing.expectEqualStrings("word", grans[0]);
    try std.testing.expectEqualStrings("segment", grans[1]);
}
