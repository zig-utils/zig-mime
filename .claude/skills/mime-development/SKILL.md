---
name: mime-development
description: Develop zig-mime — the bounded-memory streaming MIME and multipart/form-data parser shared by zig-anti-virus (Guardian), mail-os, and zig-waf. Use when editing src/walker.zig, src/multipart.zig, src/headers.zig, src/decode.zig, src/scan.zig, writing evasion/differential tests, or running zig build fuzz and bench.
---

# zig-mime development

Read [`AGENTS.md`](../../../AGENTS.md) before editing. `zig-mime` (Zig `0.17.1`,
pinned via `build.zig.zon`, `deps.yaml`, CI, and `README.md`) parses hostile
mail and HTTP multipart uploads for `zig-anti-virus`, `mail-os/mail`, and
`zig-waf`.

## 1. Architecture map

- Public API: [`src/root.zig`](../../../src/root.zig) (module `mime`)
- Streaming walker & multipart: [`src/walker.zig`](../../../src/walker.zig), [`src/multipart.zig`](../../../src/multipart.zig) (bounded `FormData`), [`src/headers.zig`](../../../src/headers.zig), [`src/scan.zig`](../../../src/scan.zig)
- Transfer-encoding & text decoders: [`src/decode.zig`](../../../src/decode.zig), [`src/decode/`](../../../src/decode/), [`src/text.zig`](../../../src/text.zig), [`src/transcript.zig`](../../../src/transcript.zig)
- Security & interop tests: [`tests/evasion.zig`](../../../tests/evasion.zig), [`tests/differential.zig`](../../../tests/differential.zig), [`tests/mail_reference.zig`](../../../tests/mail_reference.zig), [`tools/fuzz.zig`](../../../tools/fuzz.zig)

## 2. Security and streaming invariants

1. **Bounded memory always:** Stream parts and decode base64/quoted-printable
   straight into a sink; never buffer an entire message. Every nesting depth,
   header size, and line length has an explicit limit, and hitting a limit is
   reported explicitly — never silently truncated.
2. **Document every parser tolerance with a test:** Attackers exploit parser
   differentials between mail clients, proxies, and AV engines. Real-world
   tolerances (bare LF, missing final boundary, duplicate boundaries, RFC 2047/
   2231 quirks) must each have an explicit regression/evasion test.
3. **Lazy benchmark dep:** `zig-bench` is fetched only under `-Dbench=true`.

## 3. Commands

```bash
zig build test --summary all
zig build test -Doptimize=safe
zig build fuzz -Dfuzz-iterations=100000 -Dfuzz-seed=1
zig build fuzz -Dfuzz-seconds=10
zig build bench -Dbench=true -- zig-out/bench.json
bun scripts/check-pin.ts
```

## 4. Commit conventions

- Pick the lowest open `ready` + `guardian` issue (`stacksjs/guardian#2`) when
  doing roadmap work and include `Closes #N`.
- Push small conventional commits directly to `origin/main` as the human author
  with no `Co-Authored-By` trailers, and avoid em-dashes/en-dashes in docs and
  commit messages.
