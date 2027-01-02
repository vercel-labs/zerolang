# zerolang

<p>
  <a href="https://vercel.com/labs#active-experiments"><img alt="Vercel Labs Experiment" src="https://img.shields.io/badge/LABS-EXPERIMENT-0a0a0a.svg?style=for-the-badge&amp;logo=Vercel&amp;labelColor=000000" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/releases/latest"><img alt="zerolang release" src="https://img.shields.io/github/v/release/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000&amp;label=release" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000" height="28"></a>
</p>

**The toolchain for agent-written machine code**

zerolang is a set of tools and conventions for writing machine code, not a programming language.
Developers work with agents by chatting, and every artifact comes out of those conversations. An
agent writes `intent.md`, and developers read and review it. From `intent.md`, agents author the
x86-64, AArch64, or WebAssembly bytes, formal spec, proofs, and tests. Other agents review every
pull request adversarially, audit those artifacts against `intent.md` on a regular cadence, and
raise any flags to the developers. `zero` checks the bytes against the spec without compiling or
assembling them and runs the tests.

[Documentation](https://zerolang.ai/docs) · [Write a program](https://zerolang.ai/docs/writing-a-program)

## Install

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

Prebuilt `zero` binaries are attached to every
[GitHub release](https://github.com/vercel-labs/zerolang/releases) with `CHECKSUMS.txt`. On Linux
`x86_64`, place `guest-exec` next to `zero` for native `run-leaf`, `trace-leaf`, `run-elf`, `fuzz`,
and project test execution. Linux `aarch64` leaves and static ELF64 images run on the built-in
AArch64 emulator on every platform when `guest-exec` is absent, and WebAssembly modules run on the
built-in interpreter on every platform.

To build from source and run the test suites, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Run a program

The rule in [examples/dirname/intent.md](examples/dirname/intent.md) for a path like `a/b/c`
is to print the directory part, `a/b`. The agent-authored file contains the entire executable,
including its Linux header.

From a trusted checkout on Linux x86-64, pack the file and run it directly on the host:

```sh
out=$(mktemp -d)
zero pack --file examples/dirname/src/x86_64/dirname.hex --out "$out/dirname" --executable
"$out/dirname" a/b/c
```

```text
a/b
```

`pack` copies 586 bytes. It does not verify or sandbox the program. For a project that checks each
revision and runs tests before accepting it, follow [Write a program](https://zerolang.ai/docs/writing-a-program).

## Review a change

When a developer asks to change how a path without a slash works, the agent updates `intent.md`:

**`intent.md`**

```diff
 Print the directory part of the path.
-For a path without a slash, print a period.
+For a path without a slash, print an empty line.
```

Run `"$out/dirname" notes` before and after the proposed change. The checked-in program prints
`.`. The proposed test fails on that version and passes when the output is a single newline, while
`a/b/c` still prints `a/b`.

Developers review the `intent.md` diff and do not review `spec.json` manually. From the updated
`intent.md`, agents update the machine code, formal spec, [proof](https://zerolang.ai/docs/prove),
and tests. Other agents review the pull request adversarially to check that those updates match
`intent.md` and raise any flags to the developers. `zero` checks the bytes against the spec and
runs the tests.

## Routine catalog

`catalog/` ships 2339 verified routine bundles across x86-64, AArch64, and WebAssembly. Search the
catalog before writing a routine by hand, and reuse matching bundles unchanged.

```sh
zero catalog search --q find_byte --target linux-x86_64 --limit 3
zero catalog show --id core/find_byte --target linux-x86_64
zero create app --range caller:4096:64 --range find_byte:4160:64 --leaf "31 c0 c3"
zero catalog place --project app --id core/find_byte --range find_byte
```

`zero catalog place` copies the bundle bytes verbatim into the target range, records the bundle
digest in `project.json` and the receipt, and prints the range offset and ABI summary. Use
`zero catalog validate` and `zero catalog verify` to check a bundle's manifest, contract, and
bytes. Agents connected to `zero mcp` can query the catalog with `zero_catalog_search` and
`zero_catalog_show`.

## Author and edit a program

Inspect `.hex` files with `index`, `search`, `slice`, and `disassemble` instead of reading raw bytes
by hand:

```sh
zero index --file examples/dirname/src/x86_64/dirname.hex --raw
zero search --file examples/dirname/src/x86_64/dirname.hex --syscall 1 --raw
zero slice --file examples/dirname/src/x86_64/dirname.hex --routine _start --raw
zero disassemble --hex "31 c0 c3" --raw
```

Format and lint `.hex` files, compute branch and displacement updates with `offset propose` before
length-changing edits, then write, edit, and verify project ranges:

```sh
zero fmt --file leaf.hex --check && zero lint --file leaf.hex
zero new demo
zero write --project demo --range leaf_main --leaf-hex "b8 01 00 00 00 c3"
zero offset propose --project demo --range leaf_main --at 0 --expected "b8 01 00 00 00" --new "b8 02 00 00 00"
zero edit --project demo --range leaf_main --offset 0 --expected "b8 01 00 00 00" --new "b8 02 00 00 00"
zero verify --project demo
```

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
  `--stdin` or `--stdin-hex`. Under the leaf ABIs the input is read-only and capped at
  `0..4096` bytes: on `linux-x86_64` `rsi` holds the length, and on `linux-aarch64` `x1`
  holds it (`zerolang-leaf-arm64-v1`); the same cap applies on the built-in AArch64 emulator.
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
- **Proving:** `zero prove`, `zero prove-all`, `zero spec-check`, `zero spec-fmt`, `zero spec-parse`,
  `zero spec-eval`, `zero scaffold`, and `zero verify-receipt` discharge SMT functional-correctness
  and side-channel proofs with parallel solver pools (`--jobs`), deterministic `--rlimit` step
  limits, `--crosscheck-solver`, and an external proof cache outside the repository.
- **Crash triage and profiling:** every fault reports `regions`, `faultClass`, up to 64 bytes of
  `stackDump`, and `--source` line mapping. `zero profile` maps `perf script` samples to hex lines,
  and `zero profile --wasm` profiles WebAssembly modules on the built-in interpreter.

## Experimental commands

Experimental commands may change or be removed without a major release:

- `zero coverage`: out-of-band machine-code coverage (`zero test --coverage`, `zero fuzz --coverage`,
  `zero coverage report`, `show`, `export`, `merge`, and `zero coverage --project`) with LCOV and
  JSON export, annotated hex listings, threshold gates, and byte-pinned exclusions for
  `linux-aarch64` (built-in emulator) and `linux-x86_64` leaves (`guest-exec`).
- `--experimental=clobbers`: standalone read-only register liveness and clobber analysis.

## MCP server

`zero mcp` exposes 11 read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`,
`zero_offset_propose`, `zero_hex_index_search`, `zero_hex_index_slice`, `zero_coverage_report`,
`zero_coverage_show`, `zero_catalog_search`, and `zero_catalog_show`) over stdio using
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
