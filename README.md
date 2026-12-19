# zerolang

<p>
  <a href="https://vercel.com/labs#active-experiments"><img alt="Vercel Labs Experiment" src="https://img.shields.io/badge/LABS-EXPERIMENT-0a0a0a.svg?style=for-the-badge&amp;logo=Vercel&amp;labelColor=000000" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/releases/latest"><img alt="zerolang release" src="https://img.shields.io/github/v/release/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000&amp;label=release" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000" height="28"></a>
</p>

The toolchain for agent-written machine code. Programs are authored directly as x86-64 or
WebAssembly hex bytes, with no source language, compiler, assembler, or linker.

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
| Linux, arm64 | `zero-linux-arm64` | — |
| Linux, x64, musl | `zero-linux-musl-x64` | `guest-exec-linux-x64` (static) |
| Linux, arm64, musl | `zero-linux-musl-arm64` | — |
| macOS, arm64 | `zero-darwin-arm64` | — |
| macOS, x64 | `zero-darwin-x64` | — |
| Windows, x64 | `zero-win32-x64.exe` | — |

On Linux `x86_64`, place `guest-exec` next to `zero` for `run-leaf`, `trace-leaf`, `run-elf`,
`fuzz`, and project test execution.

### Build from source

Requirements: Node.js, `pnpm`, `clang`, and `lld` (Debian/Ubuntu: `apt-get install clang lld`).

```sh
git clone https://github.com/vercel-labs/zerolang
cd zerolang
pnpm install
pnpm run build          # builds dist/guest-exec and dist/zero (scriptc --strict)
install -m 0755 dist/zero ~/.local/bin/zero
install -m 0755 dist/guest-exec ~/.local/bin/guest-exec
zero --help
```

Test and cross-check commands:

```sh
pnpm run typecheck       # tsc, no emit
pnpm run test:node       # the suites against Node
pnpm run test:strict     # the same suites against dist/zero
pnpm run test:parity     # fails on any Node vs. dist/zero disagreement
pnpm test                # all three in sequence
pnpm run test:crosscheck # Zydis differential tests (requires libzydis-dev)
```

## Quick start

```sh
$ zero create demo --range leaf_sum:4096:64 --leaf "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3"
$ zero observe --project demo --range leaf_sum
$ zero edit --project demo --range leaf_sum --offset 13 --expected "48 01 c8" --new "48 01 d0"
$ zero test --project demo
$ zero receipt --project demo
```

Not implemented in this tree: the pinned ELF64 startup envelope (`envelope_digest` is
`"none:unpinned"`), whole-program static verification, project-level catalog embedding, and the
benchmark runner harness.

WebAssembly modules are the second target. A `.wasm` module is authored as hex, checked with
`zero validate-wasm` and `zero verify-wasm-leaf`, and run on the interpreter built into `zero` with
`zero trace`. The project commands do not take a wasm32 target yet. See
[WebAssembly modules](https://zerolang.ai/docs/wasm).

## Premise

The executable image is the only program artifact, and the [artifact contract](docs/artifact-contract.md)
specifies how the verifier checks an image before a change is accepted. In zerolang, an author reads
and writes a program's code directly as x86-64 or WebAssembly hex bytes. No generated code is stored
alongside authored bytes, and no tool in this repository assembles, synthesizes, relocates, or
rewrites instructions.

| Property | Current value |
| --- | --- |
| Native target | Linux `x86_64`, statically linked PIE ELF64 |
| WebAssembly targets | `wasm32-core`, `wasm32-wasi`, `wasm32-browser` |
| Leaf profile | `zerolang-leaf-v1` (max 128 B leaf, max 4,096 B stdin, 64 B stack) |
| CLI commands | 28 (`--version`, `--help`, `verify-leaf`, `verify-elf`, `run-leaf`, `trace-leaf`, `run-elf`, `fuzz`, `profile`, `lint-offsets`, `fmt`, `lint`, `lsp`, `catalog`, `new`, `create`, `observe`, `edit`, `write`, `test`, `revisions`, `receipt`, `rollback`, `offset`, `pack`, `validate-wasm`, `trace`, `verify-wasm-leaf`) |
| Catalog bundles | 40 (`arena/`: 3, `core/`: 19, `img/`: 2, `sys/`: 16, totaling 2,780 code bytes and 287 public cases) |
| Documentation | [zerolang.ai](https://zerolang.ai) |

A project directory holds one binary image (`app`) and the records that bind its specification and
verification history:

- `intent.md` records behavior, non-goals, resource limits, and ambiguity rulings.
- `tests/public.json` holds literal test cases (`stdin_hex`, `stdout`, `exit`, `limits`) with no
  expressions or test framework.
- `project.json` lists named byte ranges (`file_offset`, `capacity`, `used_length`, `allowed_edges`).
- `revisions/<digest>/` stores immutable accepted images and HMAC-authenticated `receipt.json` files
  keyed outside the project (`~/.zerolang/key` or `ZEROLANG_KEY_FILE`).

## Program format and byte view

- **Native target:** Linux `x86_64`, ELF64, statically linked, position-independent, no
  `PT_INTERP`, no dynamic section, `W^X` segments, and a non-executable stack.
- **WebAssembly targets:** `wasm32-core`, `wasm32-wasi`, and `wasm32-browser` modules, specified in
  `docs/wasm-contract.md` and described in [WebAssembly modules](https://zerolang.ai/docs/wasm).
- **Fixed ranges:** authored code lives in named byte ranges with fixed entry addresses and fixed
  capacities (project images are bounded by `MAX_IMAGE_BYTES = 1,048,576`). Unused bytes inside a
  range must equal `0xCC` trap padding.
- **Leaf ABI (`zerolang-leaf-v1`):** `rdi` holds a read-only input buffer pointer
  (`0 <= rsi <= 4096`), `rsi` holds its byte length, and `rax` carries the returned `int64_t`.
- **In-place edits:** `zero edit` performs one equal-length byte replacement at a declared offset
  after checking the expected bytes and the authenticated base revision.

Hex input is instruction-framed: one instruction per line, prefixed with its byte offset, with
optional read-only annotations after `;` (`; name:` labels, `; data:` and `; code:` span markers,
and author comments). The verifier parses only the hex bytes and discards everything after `;`.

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

The verifier fails closed on any fact it cannot prove:

- **Dual in-process decoding:** every used byte is decoded by `src/verify/decode-x64.ts` and an
  independent second decoder (`src/verify/oracle-x64.ts`) compiled into the same binary. Any
  disagreement on instruction boundaries, lengths, opcode classes, or registers rejects the
  candidate with `decoder-disagreement`.
- **Allowlist:** decoding is separate from policy. The decoder reports instruction facts, and
  `leafProfileVerdict` checks each decoded instruction against the frozen `zerolang-leaf-v1`
  allowlist of 20 scalar opcode classes (`mov`, `movzx`, `movsx`, `lea`, `alu`, `imul`, `incdec`,
  `unary`, `shift`, `cmp`, `test`, `setcc`, `cmovcc`, `jmp`, `jcc`, `call`, `push`, `pop`, `ret`,
  `nop`). Other encodings are refused by name, including `syscall`, `sysenter`, `int`, `hlt`, `ud2`,
  `rdtsc`, `xchg`, one-operand `mul`/`div`/`idiv`, `cdq`/`cqo`/`cwd`, caller-saved `push`/`pop`,
  indirect branches, SIMD/VEX/EVEX, `lock`, `rep`, overlapping instructions, and unreachable
  trailing bytes.
- **CFG, loop, and memory proofs:** builds a reducible CFG with dominators, runs forward abstract
  interpretation preserving branch length guards, certifies five-condition loop termination
  (count-up loops, pointer-walk countdown loops, and loops that count down to zero on `jnz` or
  `jne`), enforces balanced `rsp` and callee-saved registers, and checks all reads and writes
  against the input buffer and stack bounds.
- **Direct call contracts:** `zero verify-leaf --calls <table.json>` resolves `call rel32` against
  pinned target addresses, proves call-graph acyclicity, checks `RoutineContract` preconditions, and
  applies postconditions in O(1) without re-analyzing the callee.
- **External CI oracle:** `scripts/third-decoder/` and `native/xoracle/xoracle.c` cross-check
  decoded encodings against Zydis across the repository corpus and up to 10,000,000 fuzzed inputs.

## Isolated execution, crash triage, and profiling

On Linux `x86_64`, `native/guest-exec.c` runs candidate bytes in a disposable guest isolated with
user, pid, net, mnt, ipc, and uts namespaces, Landlock filesystem rules, `seccomp-bpf` allowlists,
`W^X` mappings, guard pages, external wall/CPU/RSS limits, and `ptrace` host verdicts:

- `zero run-leaf` verifies a leaf and executes it against `--stdin` or `--stdin-hex`.
- `zero trace-leaf` records register values before every instruction and compares `--predict` traces
  to report the first divergent step or register.
- `--break-offset` and `--watch-addr` arm up to four hardware breakpoint and watchpoint slots on
  `run-leaf`, `trace-leaf`, and `run-elf`. Every stop is reported in `hwHits` with its slot,
  address, image offset, and mapped source line.
- `zero run-elf` maps a static ELF64 executable at the exact virtual addresses in its program
  headers with `--argv`, read-only `--fixture-dir`, and `--allow-syscalls` (`elf-static` 29-syscall
  profile or an explicit list). Because no whole-program static verifier is implemented, `run-elf`
  always reports `"verified": false`.
- `zero fuzz` runs one whole program per case, each time with different generated bytes on `stdin`.
  The case sequence replays from `--seed`, the input that reaches each distinct fault is shrunk to
  the shortest one that reaches it, and the report maps the faulting instruction to its image
  offset and to the line, label, and author comment of `--source`. A source may skip ahead with its
  rulers, as `xxd -r` writes a file with zeros in the gap.
- **Crash triage:** every fault reports `regions`, an address-derived `faultClass`
  (`null-near-deref`, `input-oob-past-end`, `input-write-readonly`, `stack-guard-overflow`,
  `code-write-wx`, or `unmapped`), up to 64 bytes of `stackDump` from `rsp`, and with `--source`
  maps the faulting instruction pointer to its hex file, line number, label, and author comment.
- **Profiling:** `zero profile` reads a `perf script` recording made outside zerolang using
  `--file <hex>`, `--perf-input <path>`, optional `--load-va` for recordings taken at another load
  address, and `--top` for the hot-line count. It maps instruction pointers to hex lines, labels,
  and author comments, counts samples outside the image as unmapped, and refuses invalid or empty
  recordings with `perf-bad-ip` or `perf-empty`.

## Routine catalog

`catalog/` holds 40 immutable, SHA-256-sealed byte bundles:

| Domain | Bundles | Code bytes | Public cases | Verification mode | Pass `leaf-v1` |
| --- | ---: | ---: | ---: | --- | ---: |
| `catalog/core/` | 19 | 1,517 | 204 | `self_verified` | 10 / 19 |
| `catalog/arena/` | 3 | 123 | 13 | `self_verified` | 0 / 3 |
| `catalog/img/` | 2 | 692 | 11 | `self_verified` | 0 / 2 |
| `catalog/sys/` | 16 | 448 | 59 | `audited_syscall_primitive` | 0 / 16 |
| **Total** | **40** | **2,780** | **287** | 24 self-verified, 16 audited | **10 / 40** |

Validate any bundle or contract with `zero catalog validate --dir catalog/core/<name>@<version> --json`,
and verify one against its contract with `zero catalog verify --dir catalog/core/<name>@<version> --json`.
The 14 `self_verified` bundles that do not pass default `zerolang-leaf-v1` require multi-region,
writable-struct, or >128 B contract profiles. The 16 `sys/` bundles are audited raw syscall
wrappers.

## Safety

zerolang executes machine code written by an author. Run untrusted candidates only inside a
disposable, network-free guest with external limits, and never expose credentials, production data,
or host infrastructure to them. A zerolang binary run directly on a host is not sandboxed.

## License

Licensed under Apache-2.0. See [`LICENSE`](LICENSE).
