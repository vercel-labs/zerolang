# zerolang

zerolang is an AI-native machine-code development system. A zerolang project has no source
language, no compiler, no assembler, no linker, no translation step, and no extra
runtime: the native executable is the program, and it is the only source of truth.

Behavior is specified by two plain-text artifacts that a person or a model can read
and change directly:

- `intent.md` — what the program must do, its non-goals, resource limits, and the
  rulings made where the intent was ambiguous.
- `tests/public.json` — literal input bytes, expected output bytes, exit status, and
  resource limits. No expressions, no embedded scripts, no test framework.

Everything else — the executable, its accepted test results, and the proof that
nothing outside an edit changed — comes from an external evaluator that verifies and
signs what it observed.

## The bet

Small mature native programs change often. zerolang's claim is that editing those programs
directly, as verified machine code, can be **faster and cheaper than a conventional
edit-build-test loop**, because a localized change touches bytes instead of rebuilding
a translation pipeline — and because a wrong answer is caught by an independent
verifier rather than by trusting the author.

Two consequences follow, and both are load-bearing:

1. **Verification is mandatory, not optional.** There is no write-now-verify-later
   path. A write is accepted only if the image verifies statically and behaves
   correctly in an isolated guest.
2. **The structure of the program is a fixed envelope.** The bytes that a model
   authors live in named ranges inside a pinned executable envelope. Ranges have a
   fixed capacity, a fixed entry address, and fixed positions, so an in-place edit
   never moves anything else in the program.

## v1 scope

- **One target:** Linux `x86_64`, static PIE ELF64, no dynamic imports, no
  interpreter, non-executable stack.
- **Bounded leaves:** model-authored ranges are scalar or single-bounded-loop logic
  of at most 128 bytes. Larger work is decomposed into named ranges.
- **One write shape:** equal-length byte replacement at a declared offset, with the
  expected old bytes supplied by the author. No relocation, no branch relaxation, no
  code growth past the range capacity.
- **A pinned envelope for one shape of program:** bounded `stdin` (up to 4096 bytes)
  in, a single integer result out, printed in decimal. The envelope owns input,
  output, and process exit; the leaf owns the computation.
- **A leaf ABI that fits in two registers:** `rdi = const uint8_t *buf`,
  `rsi = uint64_t len`, `rax = int64_t result`. No mutable globals, no allocator, no
  heap, no shared runtime, no foreign-ELF patching.

`arm64` and other operating systems are out of scope for the single-target mode: the
same behavior on a second instruction set is a second implementation, and zerolang never
pretends otherwise.

## The two primitives

zerolang ships no sprawling CLI. It exposes the two operations an agent client actually
needs, over `--json`:

- **`observe`** — read-only. Returns bounded byte reads of a named range, digests,
  decoded instruction boundaries with a byte-offset ruler, incoming and outgoing
  register facts, allowed branch targets, capacity, and the authenticated
  `receipt.json` of the last accepted revision.
- **`edit`** — the only write path. Takes exactly one shape,
  `(base_digest, range_id, offset, expected_hex, new_hex)`, verifies the whole
  resulting image, and publishes a new immutable revision plus a fresh receipt only if
  every static and behavioral check passes.

Creating a program is not a special case: it is the first verified `edit` against a
blank pinned profile.

## Verified routine catalog

Once byte authoring is proven, programs can call a small catalog of audited,
byte-native routines instead of re-authoring common work: `read_stdin`,
`print_decimal`, `parse_int`, `memcpy`, `hash`, and `sort`. Each routine is an
immutable bundle with its own intent, literal tests, raw machine-code bytes, a fixed
calling-convention card, a content-addressed version, and a proof card against
`clang -O3` and `rustc -O3`.

Catalog bytes are placed directly into read-only ranges of the program image. There is
no linker and no relocator; a routine's address is part of the profile, and every
direct call to it is re-checked by the verifier. Benchmarks report model-authored
bytes separately from unchanged catalog bytes, so composition is never counted as raw
generation.

## Benchmarks

Four gates are preregistered: their tasks, seeds, budgets, controls, and pass or kill
thresholds are fixed before any run, and every gate is scored across multiple model
providers on identical tasks and hidden test suites. Gate definitions live in
[`docs/gates.md`](docs/gates.md). Every program and every catalog routine also carries
a per-program proof card: correctness, artifact size and update delta, cold startup,
steady-state throughput, peak memory, and accepted-edit turnaround, each reported as
"N× faster or slower" against the faster of `clang -O3 -march=<cpu>` and
`rustc -C opt-level=3 -C target-cpu=<cpu>`.

## Lab equipment

zerolang artifacts contain no compiler. The tooling that checks them is ordinary
TypeScript, and it is deliberately kept separate from the artifacts it judges:

- `zerolang-eval` — the evaluator, verifier, and benchmark harness. Written in TypeScript,
  developed and tested under Node, and shipped as a standalone binary built with
  `scriptc --strict`. CI runs the same cases through both and fails on any
  disagreement in exit status, JSON payload, or diagnostic.
- `guest-exec` — a small audited Linux C helper that only provides OS primitives a
  TypeScript runtime should not fake: W^X mappings with guard pages, `seccomp-bpf`,
  resource limits, signal capture, and bounded single-step tracing. It never
  synthesizes, patches, or translates instructions.

These tools may decode bytes, disassemble them as a read-only lens, and execute
candidates in isolation. They never assemble, rewrite, or relocate code.

## Build, test, and verify

Requirements: Node 24 or newer, `pnpm`, and `clang` plus `lld` (the `scriptc`
build links with them; on Debian/Ubuntu: `apt-get install clang lld`).

```sh
pnpm install
pnpm run typecheck      # strict TypeScript, no emit
pnpm run build          # scriptc build --strict src/index.ts -o dist/zerolang-eval
pnpm run test:node      # the test suite against the Node build
pnpm run test:strict    # the same suite against dist/zerolang-eval
pnpm run test:parity    # Node vs. scriptc --strict on identical cases
pnpm test               # all three
```

## What works today

This repository is at its starting point. `zerolang-eval` currently reports its version
and usage:

```sh
$ pnpm run build && ./dist/zerolang-eval --version --json
{"name":"zerolang-eval","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}
```

The decoders, the leaf verifier, the isolated host runner, and the benchmark harness
are not in this tree yet. Nothing here should be read as a claim that they work.

## Documentation

- [`docs/artifact-contract.md`](docs/artifact-contract.md) — the normative contract
  for `app`, `intent.md`, `tests/*.json`, `receipt.json`, catalog bundles, `observe`,
  and `edit`.
- [`docs/gates.md`](docs/gates.md) — preregistered benchmark gates and their pass and
  kill thresholds.

## Safety

zerolang executes machine code that a model wrote. Treat every candidate as hostile:
run it in a disposable, network-free guest with externally enforced limits, and never
expose production data, credentials, or infrastructure to it. The isolated host is a
testing boundary, not a runtime that programs are linked against; a zerolang executable
run directly on a desktop is not sandboxed.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
