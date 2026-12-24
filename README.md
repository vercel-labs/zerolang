# zerolang

<p>
  <a href="https://vercel.com/labs#active-experiments"><img alt="Vercel Labs Experiment" src="https://img.shields.io/badge/LABS-EXPERIMENT-0a0a0a.svg?style=for-the-badge&amp;logo=Vercel&amp;labelColor=000000" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/releases/latest"><img alt="zerolang release" src="https://img.shields.io/github/v/release/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000&amp;label=release" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000" height="28"></a>
</p>

In zerolang, plain-language intent is the input and the running program is the output. There is no
programming language to learn, no compiler, and no build step. Agents write x86-64, AArch64, or
WebAssembly machine code directly as hex bytes, and `zero` checks those exact bytes before anything
runs. People own the design going in, judge the running program coming out, and review `intent.md`,
its diff, tests, and proofs.

Documentation lives at [zerolang.ai](https://zerolang.ai).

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

1. Install `zero` with the release script above.
2. Describe what you want in plain English. Your agent records it in `intent.md` and writes the
   machine code. For example, asking to print the numbers from 1 to 5 on one line with a comma and a
   space between them corresponds to `examples/seq` (`seq -s ', ' 1 5` prints `1, 2, 3, 4, 5`).
3. Let `zero` check and run the binary, then compare the result with `intent.md`.

To run the project workflow directly from the CLI on Linux `x86_64`, start from a static PIE ELF64
template, inspect the range, replace bytes, verify the project, and check the receipt:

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

For WebAssembly (`wasm32-*` and `wasm64-*`), author a `.wasm` module as hex, pack it with
`zero pack`, check it with `zero validate-wasm` and `zero verify-wasm-leaf`, and run, fuzz, or
profile it on the built-in interpreter with `zero trace`, `zero fuzz --wasm`, and
`zero profile --wasm`. Project commands (`new`, `create`, `edit`, `write`, `test`) do not take a
`wasm32-*` or `wasm64-*` target yet. See [WebAssembly modules](https://zerolang.ai/docs/wasm).

## How it works

In a zerolang project, plain-language files (`intent.md`, optional schemas, `tests/public.json`, and
optional `spec.json`) are the input, and the binary image (`app`) is the output. People are
responsible for taste on both ends: deciding what belongs in `intent.md` going in and judging the
running program coming out. Coding agents author x86-64, AArch64, or WebAssembly machine code
directly as hex bytes, and `zero` checks the binary with two independent in-process decoders and a
fail-closed static verifier before anything runs.

- **`intent.md` describes what the program is, never a plan.** Plans live in separate documents. Any
  pull request that changes behavior updates `intent.md` in the same commit so the intent matches
  the binary at every revision.
- **`zero` never parses `intent.md`.** Developers review `intent.md` even when an agent drafts it,
  check how the implementation and proofs compare to it, and record edge-case rulings in `intent.md`
  and `tests/public.json`.
- **No generated code.** No tool in this repository compiles, assembles, synthesizes, relocates, or
  rewrites instructions. The [artifact contract](docs/artifact-contract.md) and
  [WebAssembly contract](docs/wasm-contract.md) specify how `zero` checks an image before accepting
  a revision.
- **Standalone outputs.** `examples/yes` is a 352-byte static PIE `W^X` Linux executable.
  `examples/seq` is a 970-byte static PIE `W^X` Linux executable. `examples/ocean-wasm` is a
  5,970-byte WebAssembly SIMD ocean simulation paired with a WebGPU draw pass (14 functions and 23
  loops checked) whose `intent.md` specifies a 10-second loop with no visible jump.
  `examples/pingpong` is a 6,349-byte HTTP/1.1 server with 26 syscall sites checked against 15
  allowed Linux syscalls and 6 pure leaves (243 bytes, 40 verification conditions) proved with
  experimental `zero --experimental=prove`.

## Reviewing changes

Review starts with what changed in `intent.md`, not the machine code. Ask your agent how the code
and proofs match the diff, then bring in a second agent to look for risks and untested paths.

```diff
@@ -26,3 +26,4 @@
 ## Timeout semantics

-A connection expires after 3 seconds without data.
+A connection expires 3 seconds after it opens.
+Incoming data never resets the deadline.
```

Under this rule in `examples/pingpong`, a slow client opens a connection at 0 s, sends 1 byte at
1 s, and sends 1 byte at 2 s. Neither byte resets the 3-second deadline, so the server closes the
connection at 3 s.

- **How does the code match the intent?** Your agent explains that the server sets the 3,000 ms
  deadline when the connection opens, and the proof on the 14-byte `check_timeout` routine shows
  that it never flags an active connection early.
- **What could still go wrong?** A second agent checks the boundary of the proof. The proof does not
  cover the server's main `epoll` loop, so tests send a byte every second and verify when the server
  closes the connection.

Run `zero --experimental=prove spec-fmt --spec <path>` to print a routine's formal `spec.json` in
infix notation next to `intent.md`.

## Proofs

A test checks an example. A proof shows that a rule holds for every input a routine allows.

In UTF-8, the "é" in "café" takes two bytes. Cutting the text between those two bytes breaks the
letter. For a cut inside text, a boundary routine inspects the next byte. A proof covers all 256
possible byte values at once: it shows the machine code rejects the cut for all 64 continuation
bytes (high bits `10`) and allows it for the other 192.

In `examples/pingpong`, the proof on `check_timeout` checks all 64-bit `now_ms` and `deadline_ms`
values rather than sample timestamps, confirming unchanged memory outside the stack frame and exact
expiry behavior.

Proofs are experimental and opt in behind `--experimental=prove` (or `ZERO_EXPERIMENTAL=prove`).
`zero --experimental=prove` provides `spec-check`, `spec-fmt`, `spec-eval`, and SMT-LIB2 `prove`
for `linux-x86_64`, `linux-aarch64`, ELF64 symbols (`--elf` and `--symbol`), `wasm32`, `wasm64`, and
WebAssembly Threads (`single-thread-atomics` by default, or opt-in `interference-havoc` for
shared-memory trap safety), along with constant-time and secret-erasure checks. Proofs check only
what their spec states: the UTF-8 boundary proof checks where a character can start, not whether the
whole string is valid UTF-8. See [Proving routines](https://zerolang.ai/docs/prove) and
`docs/experimental/prove.md`.

## Static verification

The verifier fails closed on any fact it cannot check:

- **Dual in-process decoding:** every used byte is decoded by two independent decoders compiled into
  `zero` (`builtin-x64`, `builtin-arm64`, `builtin-wasm32`). Any disagreement on instruction
  boundaries, lengths, opcode classes, or registers fails closed with `decoder-disagreement`.
- **Targets and ISA policies:** supports static PIE ELF64 images on `linux-x86_64` (scalar, SSE2,
  AVX2, AVX-512, CET) and `linux-aarch64` (scalar, NEON, BTI/PAC, with `x18` always refused), plus
  nine WebAssembly targets (`wasm32-core`, `wasm32-wasi`, `wasm32-browser`, `wasm64-core`,
  `wasm64-browser`, and four opt-in WebAssembly Threads targets).
- **Control flow, loops, memory, and calls:** builds a reducible CFG with dominators, checks bounded
  loop termination, constant jump tables, bounded recursion, stack and callee-saved register
  invariants, memory bounds, and 2-to-64-byte access alignment (`unaligned-memory-access` on
  unverified alignment). On WebAssembly, `verify-wasm-leaf` also checks reference types, memory
  sub-regions, WASI memory effects, indirect calls, and `memory.grow`.
- **Whole-project checks, ELF symbols, and syscall policy:** `zero verify --project` checks the
  ELF64 container (`W^X`, NX stack, guard gaps, CET or BTI/PAC, CPU-level notes), every authored
  range, `exceptions.json`, and `allowed_syscalls` (up to 128 Linux syscall names, each statically
  checked constant at `syscall` or `svc #0` with indirect control flow reaching a syscall refused).
  `zero symbols`, `zero audit`, `zero infer-contract`, and `zero verify-leaf --calls` cover ELF64
  symbols, exception ledgers, contract inference, and direct call contracts.

## Execution, fuzzing, and profiling

On Linux `x86_64`, `guest-exec` runs candidate bytes in a disposable guest isolated with user, pid,
net, mnt, ipc, and uts namespaces, Landlock filesystem rules, `seccomp-bpf` allowlists, `W^X`
mappings, guard pages, external wall/CPU/RSS limits, and `ptrace` host verdicts. On Linux `aarch64`,
a source-built `guest-exec` runs arm64 guests natively. On every other host (or when `guest-exec` is
absent), `zero` runs `linux-aarch64` leaves and static ELF64 images on its built-in AArch64 emulator
with the same JSON contract.

- `zero run-leaf` verifies a leaf (`linux-x86_64` or `linux-aarch64`) and executes it against
  `--stdin` or `--stdin-hex`.
- `zero trace-leaf` records registers before every instruction and compares `--predict` traces to
  report the first divergent step or register.
- `--break-offset` and `--watch-addr` arm up to four hardware breakpoint and watchpoint slots on
  `run-leaf`, `trace-leaf`, and `run-elf`, reported in `hwHits`.
- `zero run-elf` verifies and runs a static ELF64 executable against its `--project` with `--argv`,
  read-only `--fixture-dir`, read-write `--output-dir`, and `--allow-syscalls`. Passing
  `--unverified` skips verification and records `"verified": false`.
- `zero fuzz` runs deterministic seeded fuzzing on a native ELF (`--elf`), a project (`--project`),
  or a WebAssembly module (`--wasm`), shrinks each fault to the shortest crashing input, and maps
  faulting instructions to `--source`.
- `zero host-features` reports host CPU features and whether the host can verify and run each ISA
  profile.
- **Crash triage and profiling:** every fault reports `regions`, `faultClass`, up to 64 bytes of
  `stackDump`, and `--source` line mapping. `zero profile` maps `perf script` samples to hex lines,
  and `zero profile --wasm` profiles WebAssembly modules on the built-in interpreter.

## Experimental commands

Experimental commands may change or be removed without a major release:

- `zero coverage`: out-of-band machine-code coverage (`zero test --coverage`, `zero fuzz --coverage`,
  `zero coverage report`, `show`, `export`, `merge`, and `zero coverage --project`) with LCOV and
  JSON export, annotated hex listings, threshold gates, and byte-pinned exclusions for
  `linux-aarch64` (built-in emulator) and `linux-x86_64` leaves (`guest-exec`).
- `--experimental=prove`: `spec-check`, `spec-fmt`, `spec-eval`, and `prove` with parallel solver
  pools (`--jobs`), deterministic `--rlimit` step limits, `--crosscheck-solver`, and an external
  proof cache outside the repository.

## MCP server

`zero mcp` exposes seven read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`,
`zero_offset_propose`, `zero_hex_index_search`, and `zero_hex_index_slice`) over stdio using
newline-delimited JSON-RPC:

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
