# zerolang

<p>
  <a href="https://vercel.com/labs#active-experiments"><img alt="Vercel Labs Experiment" src="https://img.shields.io/badge/LABS-EXPERIMENT-0a0a0a.svg?style=for-the-badge&amp;logo=Vercel&amp;labelColor=000000" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/releases/latest"><img alt="zerolang release" src="https://img.shields.io/github/v/release/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000&amp;label=release" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000" height="28"></a>
</p>

**Write the intent in plain English, and let agents write the machine code.**

No compiler, no build step. Agents write the machine code directly, and zerolang checks it before it runs.

## Install

### Release binary

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

Prebuilt `zero` binaries are attached to every
[GitHub release](https://github.com/vercel-labs/zerolang/releases) with `CHECKSUMS.txt`:

| Platform | Asset | Guest helper |
| --- | --- | --- |
| Linux, x64 | `zero-linux-x64` | `guest-exec-linux-x64` (static) |
| Linux, arm64 | `zero-linux-arm64` | none (uses built-in AArch64 emulator) |
| Linux, x64, musl | `zero-linux-musl-x64` | `guest-exec-linux-x64` (static) |
| Linux, arm64, musl | `zero-linux-musl-arm64` | none (uses built-in AArch64 emulator) |
| macOS, arm64 | `zero-darwin-arm64` | none (uses built-in AArch64 emulator) |
| macOS, x64 | `zero-darwin-x64` | none (uses built-in AArch64 emulator) |
| Windows, x64 | `zero-win32-x64.exe` | none (uses built-in AArch64 emulator) |

On Linux `x86_64`, place `guest-exec` next to `zero` for native `run-leaf`, `trace-leaf`, `run-elf`,
`fuzz`, and project test execution. Linux `aarch64` leaves and static ELF64 images run on the
built-in AArch64 emulator on every platform when `guest-exec` is absent, and WebAssembly modules run
on the built-in interpreter on every platform.

### Build from source

Requirements: Node.js, `pnpm`, `clang`, and `lld` (Debian/Ubuntu: `apt-get install clang lld`).

```sh
git clone https://github.com/vercel-labs/zerolang
cd zerolang
pnpm install
pnpm run build          # builds dist/zero (and dist/guest-exec on Linux)
install -m 0755 dist/zero ~/.local/bin/zero
install -m 0755 dist/guest-exec ~/.local/bin/guest-exec  # Linux only
zero --help
```

Test and cross-check commands:

```sh
pnpm run typecheck           # tsc, no emit
pnpm run check:experimental  # verify experimental isolation
pnpm run test:node           # suites against Node
pnpm run test:strict         # suites against dist/zero
pnpm run test:parity         # fails on any Node vs. dist/zero disagreement
pnpm test                    # test:node, test:strict, and test:parity in sequence
pnpm run test:crosscheck     # Zydis differential tests (requires libzydis-dev)
```

## Quick start

Start from a static PIE ELF64 template, inspect the range, replace bytes, verify the whole project,
and check the receipt:

```sh
zero new demo
zero observe --project demo --range leaf_main
zero write --project demo --range leaf_main --leaf-hex "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3"
zero verify --project demo
zero test --project demo
zero receipt --project demo
```

For Linux AArch64 (`linux-aarch64`), pass `--target linux-aarch64` or start from the
`elf64-pie-arm64` template. Leaves and static AArch64 ELF64 images verify, run, trace, and fuzz on
any host through the built-in AArch64 emulator:

```sh
zero verify-leaf --target linux-aarch64 --hex "e0 03 01 aa c0 03 5f d6"
zero run-leaf --target linux-aarch64 --code-hex "e00301aac0035fd6" --stdin-hex "616263"
zero new demo-arm64 --template elf64-pie-arm64
zero verify --project demo-arm64
zero run-elf --elf demo-arm64/app --project demo-arm64 --stdin-hex "616263"
zero fuzz --project demo-arm64 --iterations 20 --seed 1
```

For macOS on Apple silicon, verify, run, or trace a standalone scalar leaf. This
example returns the input length, so the last two commands report `"resultDec":"3"`.

```sh
zero verify-leaf --target darwin-aarch64 --hex "e0 03 01 aa c0 03 5f d6"
zero run-leaf --target darwin-aarch64 --code-hex e00301aac0035fd6 --stdin-hex 616263
zero trace-leaf --target darwin-aarch64 --code-hex e00301aac0035fd6 --stdin-hex 616263
```

The `zerolang-leaf-darwin-arm64-v1` profile requires verification and runs in the
built-in AArch64 emulator on every host. Use `--target darwin-aarch64` with `fmt`,
`lint`, `lint-offsets`, and `offset propose --file` for Arm64 hex sources.
`zero verify-macho --macho <path>` checks the layout of a thin macOS Arm64 executable.
It leaves instructions and signatures unchecked.

To run a project natively on Apple silicon, start with the pinned Mach-O template.
The starter counts the three input bytes and prints `3` followed by a newline.

```sh
zero new count --target darwin-aarch64
zero verify --project count --full
zero run-macho --project count --stdin-hex 616263
```

`run-macho` verifies the editable leaf and fixed startup, ad-hoc signs a temporary
copy, and launches it through macOS `sandbox-exec`. The project stays unsigned.

For WebAssembly (`wasm32-*` and `wasm64-*`), author a `.wasm` module as hex, pack it, check it with
`zero validate-wasm` and `zero verify-wasm-leaf`, and run, fuzz, or profile it on the built-in
interpreter with `zero trace`, `zero fuzz --wasm`, and `zero profile --wasm`. Project commands
(`new`, `create`, `edit`, `write`, `test`) do not take a `wasm32-*` or `wasm64-*` target yet. See
[WebAssembly modules](https://zerolang.ai/docs/wasm).

## How it works

In a zerolang project, plain-language documentation (`intent.md`, optional schemas, `tests/public.json`, and optional `spec.json`) is the input, and the running program is the output. People own the design going in and judge the running program coming out. Coding agents write x86-64, AArch64, or WebAssembly machine code directly as hex bytes, other agents audit it against `intent.md`, and `zero` checks the binary with two independent in-process decoders and a fail-closed static verifier before anything runs.

- **`intent.md` describes what the program is, never a plan.** Plans live in separate documents. Any pull request that changes behavior updates `intent.md` in the same commit so the intent matches the binary at every commit and reviewers read the intent diff first.
- **`zero` never parses `intent.md`.** Even when an agent drafts `intent.md`, developers review it closely, ask how the implementation and checks compare to it, and record edge-case rulings in `intent.md` and `tests/public.json`.
- **Inspectable standalone outputs.** `examples/yes` is a 352-byte static PIE `W^X` Linux executable (`176` B ELF64 header and `176` B x86-64 code, zero linked libraries, checked and tested). `examples/ocean-wasm` is a 5,970-byte WebAssembly SIMD ocean simulation paired with a WebGPU draw pass (`14` functions and `23` loops checked). `examples/pingpong` is a 6,349-byte HTTP/1.1 server with a fixed 3,000 ms slow-client deadline, 26 syscall sites checked against 15 allowed Linux syscalls, and 6 pure leaves (`243` B, `40` verification conditions, including the 14-byte `check_timeout` routine) proved with experimental `zero --experimental=prove`.
- **Fail-closed checking and experimental proofs.** `zero verify` exits `1` on decoder disagreements, unbounded loops, illegal memory accesses, and unapproved syscalls. Opt-in `zero --experimental=prove` runs an SMT solver on critical pure routines and writes `zerolang-proof-receipt-v2` reports.
- **Single binary across 7 platforms.** Ships the `zero` CLI, `zero mcp`, `zero lsp`, a built-in AArch64 emulator, and a built-in WebAssembly interpreter.

The [artifact contract](docs/artifact-contract.md) and [WebAssembly contract](docs/wasm-contract.md)
specify how `zero` checks an image before a change is accepted. No tool in this repository
assembles, synthesizes, relocates, or rewrites instructions.

| Property | Current value |
| --- | --- |
| Native targets | `linux-x86_64`, `linux-aarch64` (statically linked PIE ELF64) |
| WebAssembly targets | `wasm32-core`, `wasm32-wasi`, `wasm32-browser`, `wasm64-core`, `wasm64-browser`, `wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads` |
| Leaf profiles | `zerolang-leaf-v1` (x86-64), `zerolang-leaf-arm64-v1` (AArch64), `zerolang-wasm32-leaf-v1` (wasm32), `zerolang-wasm64-leaf-v1` (wasm64), `zerolang-wasm32-threads-v1` / `zerolang-wasm64-threads-v1` (wasm threads) |
| CLI commands | `verify`, `audit`, `verify-leaf`, `infer-contract`, `verify-elf`, `symbols`, `run-leaf`, `trace-leaf`, `run-elf`, `fuzz`, `profile`, `lint-offsets`, `fmt`, `lint`, `index`, `search`, `slice`, `lsp`, `mcp`, `new`, `create`, `observe`, `edit`, `write`, `test`, `revisions`, `receipt`, `rollback`, `offset`, `pack`, `skills`, `host-features`, `project-abi`, `validate-wasm`, `trace`, `verify-wasm-leaf` (plus `--version`, `--help`, `--scope`, and experimental `coverage`) |
| Experimental commands | `zero coverage` (machine-code coverage) and opt-in `--experimental=prove` (`spec-check`, `spec-fmt`, `spec-eval`, `prove` for x86-64, AArch64, ELF64 symbols, wasm32, wasm64, and wasm32-threads / wasm64-threads, with functional, shared-memory trap-safety, and side-channel proofs) |
| Documentation | [zerolang.ai](https://zerolang.ai) |

A project directory holds one binary image (`app`) and the records that bind its specification and
verification history:

- `intent.md` describes behavior, non-goals, resource limits, and ambiguity rulings in present tense.
- `tests/public.json` holds literal test cases (`stdin_hex`, `stdout`, `exit`, `limits`) with no
  expressions or test framework.
- `project.json` lists named byte ranges (`file_offset`, `capacity`, `used_length`, `allowed_edges`)
  and project settings.
- `exceptions.json` records reviewed, byte-pinned verifier exceptions when a project uses them.
- `revisions/<digest>/` stores immutable accepted images and HMAC-authenticated `receipt.json` files
  keyed outside the project (`~/.zerolang/key` or `ZEROLANG_KEY_FILE`).

## Program format and byte view

- **Native targets:** Linux `x86_64` and Linux `aarch64`, ELF64, statically linked,
  position-independent, no `PT_INTERP`, no dynamic section, `W^X` segments, and a non-executable
  stack. Templates `elf64-pie`, `elf64-pie-simd`, `elf64-pie-avx2`, `elf64-pie-avx2-cet`,
  `elf64-pie-avx512`, `elf64-pie-avx512-cet`, `elf64-pie-cet`, `elf64-pie-arm64`,
  `elf64-pie-neon-arm64`, `elf64-pie-bti-arm64`, and `elf64-pie-neon-bti-arm64` ship with pinned
  startup envelopes.
- **WebAssembly targets:** `wasm32-core`, `wasm32-wasi`, `wasm32-browser`, `wasm64-core`,
  `wasm64-browser`, and the four opt-in WebAssembly Threads targets (`wasm32-core-threads`,
  `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads`), specified in
  `docs/wasm-contract.md` and described in [WebAssembly modules](https://zerolang.ai/docs/wasm).
- **Fixed ranges:** authored code lives in named byte ranges with fixed entry addresses and fixed
  capacities (project images are bounded by `MAX_IMAGE_BYTES = 1,048,576`). Unused bytes inside a
  range hold trap padding (`0xCC` on x86-64, `00 00 20 d4` `brk #0` on AArch64, `0x00` on
  WebAssembly).
- **Leaf ABIs:** on `linux-x86_64`, `rdi` holds the read-only input buffer pointer
  (`0 <= rsi <= 4096`), `rsi` holds its byte length, and `rax` returns `int64_t`. On `linux-aarch64`,
  `x0` holds the input buffer pointer, `x1` holds its byte length, and `x0` returns `int64_t`.
- **In-place edits and writes:** `zero edit` performs one equal-length byte replacement at a
  declared offset after checking the expected bytes and the authenticated base revision. `zero write`
  replaces a whole range and refills slack.

Hex input is instruction-framed: one instruction per line, prefixed with its byte offset, with
optional read-only annotations after `;` or `#` (`; name:` labels, `; data:` and `; code:` span
markers, `word-order: le32` declarations, and author comments). The verifier parses only the hex
bytes and discards comments.

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 11          ; jz 0018
0007: 31 d2          ; xor edx, edx
0009: 0f b6 0c 17    ; movzx ecx, byte [rdi+rdx]
000d: 48 01 c8       ; add rax, rcx
0010: 48 ff c2       ; inc rdx
0013: 48 39 f2       ; cmp rdx, rsi
0016: 72 f1          ; jb 0009
0018: c3             ; ret
```

This 25-byte leaf (10 instructions) sums the unsigned bytes of its input. It guards empty input
(`test rsi, rsi`), bounds every read (`rdx < rsi`), and makes monotone progress on its back edge
(`inc rdx`).

## Static verification

The verifier fails closed on any fact it cannot check:

- **Dual in-process decoding:** every used byte is decoded by two independent decoders compiled into
  the same binary (`builtin-x64` for x86-64, `builtin-arm64` for AArch64, and `builtin-wasm32` for
  WebAssembly). Any disagreement on instruction boundaries, lengths, opcode classes, or registers
  rejects the candidate with `decoder-disagreement`.
- **ISA profiles and allowlists:** decoding is separate from policy. x86-64 ships `zerolang-leaf-v1`,
  `zerolang-func-v2`, `zerolang-simd-v1`, `zerolang-module-v1`, `zerolang-avx2-v1`, and
  `zerolang-avx512-v1`. AArch64 ships `zerolang-leaf-arm64-v1` and `zerolang-neon-arm64-v1` (with
  platform register `x18` always refused). WebAssembly ships `zerolang-wasm32-leaf-v1`,
  `zerolang-wasm32-simd-v1`, `zerolang-wasm32-wasi-v1`, `zerolang-wasm32-browser-v1`,
  `zerolang-wasm64-leaf-v1`, `zerolang-wasm64-simd-v1`, `zerolang-wasm64-browser-v1`,
  `zerolang-wasm32-threads-v1`, `zerolang-wasm32-browser-threads-v1`,
  `zerolang-wasm64-threads-v1`, and `zerolang-wasm64-browser-threads-v1`.
- **CFG, loop, memory, and call checks:** builds a reducible CFG with dominators, runs forward
  abstract interpretation preserving branch length guards, checks bounded loop termination,
  checks constant jump tables, checks declared bounded recursion, enforces stack and callee-saved
  register invariants, and checks reads and writes against declared regions and stack bounds. It
  checks the alignment every access requires, from 2 to 64 bytes, across the stack, the
  RIP-relative constant segment, and pointer regions, and refuses an access whose alignment it
  cannot verify as `unaligned-memory-access`. On WebAssembly, `verify-wasm-leaf` also checks
  reference types, memory sub-regions, WASI memory effects, indirect calls, and `memory.grow`.
- **Whole-project verification, ELF symbols, and auditing:** `zero verify --project <dir>` checks
  the ELF64 container (x86-64 and AArch64, including `W^X`, NX stack, guard gaps, CET IBT/SHSTK,
  and AArch64 BTI/PAC), applies the project's ISA profile and `GNU_PROPERTY` CPU-level note,
  checks every authored range, audits `exceptions.json`, and optionally lints `--source`.
  `zero symbols --elf <path>` lists function symbols in an ELF64 binary and audits `PT_LOAD`
  mapping and dynamic relocations, and `zero verify-leaf` and `zero infer-contract` accept
  `--elf <path> --symbol <name>` to check or infer contracts for relocation-free ELF64 symbols.
  `zero audit` audits `exceptions.json` and inline `@unsafe` markers against live image bytes.
  `zero infer-contract` infers and checks a `zerolang-contract-v1` signature from machine-code
  bytes. Under `zerolang-simd-v1`, x86-64 decoding also admits SSE2 scalar double-precision
  instructions at the `havoc` lifting tier. `zero mcp` serves verify, prove, test, lint,
  `offset propose`, and `hex-index` tools over stdio.
- **Syscall policy for ELF images:** a project may declare `allowed_syscalls`, a list of up to 128
  canonical Linux syscall names. `zero verify-elf` accepts an authored `syscall` or `svc #0` only at
  a decoded instruction whose number register holds a statically checked constant in that list, and
  refuses every indirect jump, indirect call, and uncontrolled return that could reach a trusted
  syscall site. A span may return only when a direct `call` at offset 0 enters it, or the loader
  starts it as the entry, and it issues no syscall, makes no call or memory write, and leaves the
  stack pointer alone. `zero write` and `zero rollback` keep the list.
- **Direct call contracts:** `zero verify-leaf --calls <table.json>` resolves direct calls against
  pinned contracts, checks preconditions, and applies postconditions in O(1).

## Isolated execution, emulation, fuzzing, and profiling

On Linux `x86_64`, `guest-exec` runs candidate bytes in a disposable guest isolated with user, pid,
net, mnt, ipc, and uts namespaces, Landlock filesystem rules, `seccomp-bpf` allowlists, `W^X`
mappings, guard pages, external wall/CPU/RSS limits, and `ptrace` host verdicts. On Linux `aarch64`,
a source-built `guest-exec` runs arm64 guests natively. On every other host (or when `guest-exec` is
absent), `zero` runs `linux-aarch64` leaves and static `EM_AARCH64` ELF64 images (including static
PIE `ET_DYN`) on its built-in AArch64 emulator with the same JSON contract.

- `zero run-leaf` verifies a leaf (`linux-x86_64`, `linux-aarch64`, or `darwin-aarch64`) and executes it against
  `--stdin` or `--stdin-hex`.
- `zero trace-leaf` records register values before every instruction and compares `--predict` traces
  to report the first divergent step or register.
- `--break-offset` and `--watch-addr` arm up to four hardware breakpoint and watchpoint slots on
  `run-leaf`, `trace-leaf`, and `run-elf`. Every stop is reported in `hwHits` with its slot,
  address, image offset, and mapped source line.
- `zero run-elf` runs a static ELF64 executable (`x86_64` via `guest-exec`, `aarch64` via native
  `guest-exec` or the built-in emulator) with `--argv`, read-only `--fixture-dir`, read-write
  `--output-dir`, and `--allow-syscalls`. It verifies the image first, with the same verifier and
  the same project `zero verify-elf` reads, and an image it refuses never runs. `--project DIR`
  names that project, and a run without it is refused. `--unverified` skips verification, and the
  report then carries `"verified": false`.
- `zero fuzz` runs a native ELF (`--elf`), a project (`--project`), or a WebAssembly module
  (`--wasm`) on deterministic seeded inputs, shrinks each fault to the shortest crashing input, and
  maps faulting instructions to `--source`.
- `zero host-features` reports the host CPU features and, for each ISA profile, whether this host
  can verify and run it. The run commands pass the CPU level the verified code needs to the guest
  and refuse with `cpu-feature-missing` on a host below it.
- **Crash triage:** every fault reports `regions`, an address-derived `faultClass`
  (`null-near-deref`, `input-oob-past-end`, `input-write-readonly`, `stack-guard-overflow`,
  `code-write-wx`, or `unmapped`), up to 64 bytes of `stackDump`, and with `--source` maps the
  faulting instruction pointer to its hex file, line number, label, and author comment.
- **Profiling:** `zero profile` maps `perf script` samples to native hex lines, labels, and author
  comments (`--file`, `--perf-input`, `--load-va`, `--top`), and `zero profile --wasm` profiles a
  WebAssembly module directly on the built-in interpreter.

## Experimental commands

Experimental commands may change or be removed without a major release. `zero coverage` is
experimental on the main command surface, and two additional feature sets require
`--experimental=<name>` (or `ZERO_EXPERIMENTAL=<name>`):

- `zero coverage` (experimental): out-of-band machine-code coverage (`zero test --coverage`,
  `zero fuzz --coverage`, `zero coverage report`, `show`, `export`, `merge`, and one-step
  `zero coverage --project`) with LCOV 2.0 and JSON export, annotated hex listings, threshold
  gates, and byte-pinned exclusions for `linux-aarch64` (built-in emulator) and `linux-x86_64`
  leaves (`guest-exec`).
- `--experimental=prove`: `zero spec-check`, `zero spec-fmt`, `zero spec-eval`, and SMT-LIB2
  functional-correctness proving (`zero prove`) for `linux-x86_64` (scalar, SSE2, AVX2 + BMI1 +
  `bzhi` + `popcnt`, and AVX-512 EVEX integer + opmask, including verified `--callee` and
  `--callee-tail` call summaries and `--elf`/`--symbol` proving), `linux-aarch64` (scalar and
  ARMv8.0-A NEON integer, including `--smt-only` loop and memory-bounds proofs and
  `--elf`/`--symbol`), `wasm32` (Core, Bulk, and SIMD128), `wasm64` (Memory64 Core, Bulk, and
  SIMD128), and `wasm32-threads` / `wasm64-threads` (all 67 `0xfe` atomic opcodes, defaulting to
  unshared linear memory under `--concurrency-model single-thread-atomics` with opt-in
  shared-memory trap-safety proofs under `--concurrency-model interference-havoc`), with
  constant-time and secret-erasure proofs across all six targets (unshared only on threads
  targets). Proofs emit frozen `zerolang-proof-receipt-v2` reports, run on a solver pool behind
  `--jobs`, support deterministic `--rlimit` step limits and the stability regression gate
  (`pnpm run test:prove:stability`), and cache solved results outside the repository. See
  `docs/experimental/prove.md`.

## MCP server

`zero mcp` exposes seven read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`,
`zero_offset_propose`, `zero_hex_index_search`, and `zero_hex_index_slice`) over stdio using
newline-delimited JSON-RPC 2.0:

```json
{
  "mcpServers": {
    "zero": {
      "command": "zero",
      "args": ["mcp"]
    }
  }
}
```

See the [MCP server reference](https://zerolang.ai/docs/cli/mcp) for schemas, output limits, and
safety boundaries.

## Safety

zerolang executes machine code written by an author. Run untrusted candidates only inside a
disposable, network-free guest with external limits, and never expose credentials, production data,
or host infrastructure to them. A zerolang binary run directly on a host is not sandboxed.

## License

Licensed under Apache-2.0. See [`LICENSE`](LICENSE).
