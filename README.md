# zerolang

zerolang is a development system for programs written directly as hex machine code. An author
writes the bytes of an executable, and a verifier checks the whole image and runs it in an
isolated guest before a change is accepted. There is no source language, no compiler, no
assembler, and no linker.

The executable is the program, and it is the only source of truth. What the program must do is
specified by plain-text artifacts that a person or a model can read and change directly:

- `intent.md` records the behavior, the non-goals, the resource limits, and the ruling made
  wherever the intent was ambiguous.
- `tests/public.json` holds literal input bytes, expected output bytes, exit status, and limits.
  It contains no expressions, no embedded scripts, and no test framework.

## What the verifier accepts

Format v1 defines one target and one write shape.

- **Target:** Linux `x86_64`, static PIE ELF64, no dynamic imports, no interpreter, and a
  non-executable stack.
- **Ranges:** authored code lives in named byte ranges inside a pinned envelope. Each range has a
  fixed entry address and a fixed capacity, so an in-place edit moves nothing else in the
  program. A leaf is at most 128 bytes of scalar or single-bounded-loop logic.
- **Envelope:** reads up to 4096 bytes from stdin, calls one leaf, prints the returned integer in
  decimal on stdout, and exits. The envelope owns the process boundary; the leaf owns the
  computation.
- **Leaf ABI:** `rdi` is the input buffer, `rsi` is its length, and `rax` carries the result.
- **Writes:** one equal-length byte replacement at a declared offset, with the expected old bytes
  supplied by the author. No relocation, no branch relaxation, and no growth past the range
  capacity.

Bytes are written as hex, framed by decoded instruction. The verifier parses only the hex bytes
and discards everything after `;`, so a comment is a read-only lens and never assembles into the
program.

```text
0000: 31 c0          ; xor eax, eax
0002: 31 c9          ; xor ecx, ecx
0004: 48 39 f1       ; cmp rcx, rsi
0007: 73 0b          ; jae 0014
0009: 0f b6 14 0f    ; movzx edx, byte [rdi+rcx]
000d: 01 d0          ; add eax, edx
000f: 48 ff c1       ; inc rcx
0012: eb f0          ; jmp 0004
0014: c3             ; ret
```

The listing above is a complete leaf: it sums the input bytes. The [examples page][examples]
gives the tests and observed output for it.

## Operations

The evaluator exposes two operations, each with a `--json` payload.

- `observe` is read-only. It returns bounded byte reads of a range, digests, decoded instruction
  boundaries with a byte-offset ruler, register facts, allowed branch targets, the authenticated
  `receipt.json` of the last accepted revision, and the first failing witness after a refused
  edit.
- `edit` is the only write path. It takes `(base_digest, range_id, offset, expected_hex,
  new_hex)`, verifies the whole resulting image, and publishes an immutable revision with a fresh
  receipt only if every static and behavioral check passes. A stale base, a mismatch in the
  expected bytes, or a range that would exceed its capacity is refused with a failure code, and
  the project is left unchanged.

Creating a program is the first verified `edit` against a blank pinned profile.

## Verification

Every write is verified before it can be observed.

- The envelope digest, segment permissions, and every byte outside the declared span are checked
  against the prior revision.
- The used region is decoded twice, by the built-in allowlist decoder and by an independent
  external decoder. Any disagreement on an instruction boundary, a length, or an opcode class
  rejects the candidate, and a missing oracle fails closed.
- Only the v1 scalar subset is allowed. `syscall`, `int`, indirect jumps, SIMD encodings,
  overlapping instructions, and loops without a checked bound are rejected.
- Statically accepted bytes still run as hostile code in a disposable guest with no network and
  limits enforced from outside.

Each accepted image carries a `receipt.json` that binds the image digest, the intent and tests
digests, the prior revision, the verifier and policy it applied, the per-case results, one record
per range, and the envelope digest. The evaluator produces the receipt; a receipt supplied by an
author grants nothing.

## Verified routine catalog

Common work is available as audited byte bundles instead of re-authored bytes: `read_stdin`,
`print_decimal`, `parse_int`, `memcpy`, `hash`, and `sort`. Each bundle carries its intent, tests,
raw machine-code bytes, a calling-convention card, a content-addressed version, and a proof card
against `clang -O3` and `rustc -O3`.

Catalog bytes are placed directly into read-only ranges of the program image. There is no linker
and no relocator: a routine's address is part of the profile, and every direct call to it is
re-checked by the verifier. Benchmarks report authored bytes separately from unchanged catalog
bytes.

## Install

Release 0.10.0 installs from npm and provides the `zerolang-eval` command. It requires Node.js 24
or newer.

```sh
npm install -g zerolang@0.10.0
zerolang-eval --version --json
```

The install script does the same thing into `$HOME/.zerolang` without root:

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

## Build from source

The tooling is TypeScript. It runs under Node for development and ships as a standalone binary
built with `scriptc --strict`. `clang` and `lld` must be on `PATH` (on Debian and Ubuntu:
`apt-get install clang lld`).

```sh
pnpm install
pnpm run typecheck      # tsc, no emit
pnpm run build          # scriptc build --strict src/index.ts -o dist/zerolang-eval
pnpm run test:node      # the suite against the Node build
pnpm run test:strict    # the same suite against dist/zerolang-eval
pnpm run test:parity    # Node and the scriptc binary on identical cases
pnpm test               # all three
```

The parity check is a release gate: any disagreement between the Node build and the shipped
binary in exit status, JSON payload, or diagnostic fails CI.

## What works in 0.10.0

This release ships the v1 artifact contract and the evaluator scaffold. `zerolang-eval` reports
its version and usage:

```sh
$ zerolang-eval --version --json
{"name":"zerolang-eval","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}
```

The decoders, the leaf verifier, the isolated host runner, and the benchmark harness are not in
this release, and `observe` and `edit` are specified but not implemented. Nothing here should be
read as a claim that they work.

## Lab equipment

zerolang artifacts contain no compiler. The tooling that checks them is ordinary TypeScript, kept
separate from the artifacts it judges:

- `zerolang-eval` is the evaluator, verifier, and benchmark harness.
- `guest-exec` is a small audited Linux C helper that provides the OS primitives a TypeScript
  runtime should not fake: W^X mappings with guard pages, seccomp filters, resource limits,
  signal capture, and bounded tracing. It never synthesizes, patches, or translates instructions.

These tools may decode bytes, disassemble them as a read-only lens, and execute candidates in
isolation. They never assemble, rewrite, or relocate code.

## Documentation

The website in `docs/` is served at [zerolang.ai](https://zerolang.ai). It is a standalone
Next.js app with its own `package.json`, outside the root pnpm workspace; run `pnpm install` and
then `pnpm dev` inside `docs/` to work on it. Vercel builds it with the project root set to
`docs/`.

The site covers
[installation][install], [getting started][start], the [CLI][cli], the [program format][format],
the [catalog][catalog], and [examples][examples].

- [`docs/artifact-contract.md`](docs/artifact-contract.md) is the normative contract for `app`,
  `intent.md`, `tests/*.json`, `receipt.json`, catalog bundles, `observe`, and `edit`.
- [`AGENTS.md`](AGENTS.md) holds the contributor rules, including the one that outranks the
  others: zerolang artifacts contain no generated code.

## Safety

zerolang executes machine code that an author wrote. Treat every candidate as hostile: run it in a
disposable, network-free guest with limits enforced from outside, and never expose production
data, credentials, or infrastructure to it. The isolated guest is a testing boundary, not a
runtime that programs link against. A zerolang executable run directly on a desktop is not
sandboxed.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

[install]: https://zerolang.ai/install
[start]: https://zerolang.ai/getting-started
[cli]: https://zerolang.ai/cli
[format]: https://zerolang.ai/program-format
[catalog]: https://zerolang.ai/catalog
[examples]: https://zerolang.ai/examples
