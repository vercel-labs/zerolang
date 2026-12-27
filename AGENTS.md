# Contributor Notes

zerolang is an AI-native machine-code development system. The executable is the program;
there is no source language, compiler, assembler, or linker for zerolang artifacts.

## The one rule that outranks the others

**zerolang artifacts contain no generated code.** No part of a zerolang program may be
produced by a compiler, an assembler, a script that emits instruction bytes, or a
macro that expands into instructions. The bytes in a program image are either
authored directly (a model or a person writing them out) or taken unmodified from the
verified routine catalog.

Tooling in this repository is **lab equipment**: it may decode bytes, disassemble them
as a read-only lens, hash them, compare them, and execute candidates in isolation. It
must never assemble, synthesize, rewrite, relocate, or "repair" an instruction
sequence. If a change needs different bytes, the author supplies those bytes.

`zero offset propose` is lab equipment under the same rule. A replacement of a different
length moves every instruction after it, so the command computes the displacement bytes
that keep each branch, call, and RIP-relative operand reaching its target, and prints
them with the arguments that apply them. It writes no byte, no revision, and no receipt,
it never widens an encoding, and the bytes it prints are the author's to supply. It names
a command line only for a command the build answers to, so a suggestion never exits 2.

## Repository layout

- `src/`: `zero`, one command for the project tool, the evaluator, the verifier, and the
  benchmark harness.
- `native/`: `guest-exec` isolation helpers and audited OS host runtime templates (such as
  `app-template-macos.m` for opt-in `host-abi-app-v1`). Host templates are lab/runtime
  equipment compiled from audited source with zero prebuilt binaries committed to git; guest
  program bytes (`core_code`, `core_rodata`, catalog placements) remain strictly zero
  generated code.
- `bench/`: benchmark manifests, providers, oracles, and reports.
- `catalog/`: verified routine catalog bundles (`<name>@<version>/`).
- `test/`: tests for the tooling.
- `docs/`: normative documentation: the artifact contract and the benchmark gates.

## Language and build

All tooling is TypeScript. It is developed and tested under Node 24, and shipped as a
standalone binary built with `scriptc --strict`:

```sh
pnpm install
pnpm run typecheck      # tsc, no emit
pnpm run build          # scriptc build --strict src/cli.ts -o dist/zero
pnpm run test:node      # suite against the Node build
pnpm run test:strict    # same suite against dist/zero
pnpm run test:parity    # Node vs. scriptc --strict, fails on any disagreement
```

- Write TypeScript that both runtimes accept: erasable syntax only (no enums, no
  namespaces, no parameter properties), explicit `.ts` extensions on relative
  imports, and typed shapes instead of `any`.
- `clang` and `lld` must be on `PATH`; `scriptc` links through them.
- `scriptc --strict` fails on constructs that measure distance from optimal code, and
  on any Node-only fallback. Keep the code inside the statically compiled subset; do
  not silence a finding with `// scriptc-allow` unless the reason is written down.
- Any change that touches the CLI surface, the JSON payloads, or exit codes must keep
  Node and the `scriptc --strict` binary in exact agreement. The parity check is the
  release gate, not a formality.

## Contract discipline

- `docs/artifact-contract.md` is normative. Changing a JSON field name, a digest
  input, a range record, or an exit code means changing that document in the same
  change.
- Exit codes and JSON payloads are agent-facing API. Add fields; do not silently
  repurpose existing ones.
- The verifier fails closed. Never turn an unprovable case into a warning, a skip, or
  a best-effort acceptance. A new allowlist entry needs positive and negative tests.
- Never commit a generated executable, a build artifact, a benchmark run directory, a
  receipt, or anything under `.zerolang-bench/`.

## Tests

- Every positive fixture needs a matching negative fixture: an undecodable byte, a
  disallowed encoding, an out-of-range branch target, a capacity overflow, a missing
  loop guard.
- Tests run under both runtimes. A test that can only pass under Node is a bug in the
  test or in the code it covers.
- Hidden oracles stay out of prompts and out of the same module as the runner that
  consults them.
- Keep the suites fast enough to run locally before every change. `pnpm test` is the
  expected pre-change-and-commit loop.

## Benchmarks

- Gates are preregistered: tasks, seeds, budgets, controls, and thresholds are fixed
  before a run, and a run that changes them is a new run, not an improvement.
- Charge everything to the model being scored: context, retries, verification, and
  failed attempts. Never report a result on survivors alone.
- Report speed as "N× faster" or "N× slower". Never report a bare ratio.
- Report model-authored bytes and unchanged catalog bytes separately.
- A confident-sounding number with no raw log behind it is a bug.

## Documentation

Documentation describes the current behavior of the system and how to use it. It does
not narrate internal history, validation stories, or intended future work. If
something does not work yet, say so plainly instead of describing it as if it does.
