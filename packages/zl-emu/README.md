# zl-emu

A freestanding x86-64 user-mode emulator compiled to WebAssembly. It runs zerolang programs in a
page table the host controls, so a browser page can execute a raw leaf or a static ELF64 image
without an operating system underneath.

It implements the integer core, the page table, the leaf and ELF64 loaders, and the WebAssembly ABI.
A syscall stops the run and is answered by the host.

Build output: 33,689 bytes raw, 13,065 bytes gzip, built with
`zig build -Dtarget=wasm32-freestanding -Doptimize=ReleaseSmall`.

## Quick start

```sh
cd packages/zl-emu
zig build                                     # the wasm module, release-small by default
zig build -Dtarget=wasm32-freestanding -Doptimize=ReleaseSmall
zig build test                                # the unit tests, natively
zig build size                                # raw and gzip size against the budget
node --test test/core.test.ts                 # the end-to-end suite
```

The module is built for the wasm MVP feature set with the CPU model pinned in `build.zig`.
`wasm-validate` accepts it with mutable globals, sign extension, saturating float-to-int, SIMD,
multi-value, bulk memory, and reference types all disabled. The module imports nothing and exports
its own linear memory.

## ABI

Every export takes and returns integers, and every guest address is a 64-bit integer.

| Export | Purpose |
| --- | --- |
| `zl_abi_version` | 1 for this ABI |
| `zl_reset` | Clears the machine and the staging arena |
| `zl_alloc(bytes)` | Reserves staging bytes in linear memory and returns the address |
| `zl_load_leaf(code, codeLen, input, inputLen)` | Loads a raw leaf, returns 0 on success |
| `zl_load_elf(image, imageLen, args, argsLen)` | Loads an ELF64 image, returns 0 on success |
| `zl_call(entry)` | Re-enters a leaf, resetting the stack and the return address |
| `zl_run(steps)` | Runs up to `steps` instructions and returns a stop code |
| `zl_ret(value)` | Writes RAX, which answers a pending syscall |
| `zl_reg`, `zl_set_reg`, `zl_pc`, `zl_steps`, `zl_flags` | Register and state access |
| `zl_fault_kind`, `zl_fault_addr`, `zl_fault_ip` | The last fault |
| `zl_read`, `zl_write` | Guest memory through the permission check |
| `zl_peek` | Guest memory without the permission check |
| `zl_region_count`, `zl_region` | The mapped region table |
| `zl_frames_used`, `zl_max_frames`, `zl_ret_sentinel` | Loader facts |

`zl_run` returns one of four stop codes:

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `syscall` | RAX holds the number and RDI, RSI, RDX, R10, R8, R9 hold the arguments. Call `zl_ret` and `zl_run` again. |
| 1 | `returned` | The guest returned to the sentinel the loader pushed on the stack |
| 2 | `fault` | A memory or execution fault, a divide error, or a rejected encoding |
| 3 | `budget` | The step budget ran out with the guest still running |

Fault kinds are `not-present`, `write-denied`, `exec-denied`, `illegal-instruction`, `divide-error`,
`out-of-frames`, and `write-xor-execute`. A fault names the byte the failing access touched in
`zl_fault_addr`, and the instruction in `zl_fault_ip`.

## Guest layouts

A leaf gets the layout `native/guest-exec.c` gives it, so the same bytes run the same way in both
places.

| Region | Address | Size | Permissions |
| --- | --- | --- | --- |
| code | `0x10000000` | up to 64 KiB | read, execute |
| code guard | `0x0ffff000` | 4 KiB | none |
| input | `0x20001000` | 4 KiB, right aligned | read |
| input guard | `0x20002000` | 4 KiB | none |
| stack | `0x30001000` | 64 KiB | read, write |
| stack guard | `0x30000000` | 4 KiB | none |

At entry RDI is the input buffer, RSI is its length, and the stack holds the return address
`0x10010000`. A `ret` that pops that address stops the run with `returned`.

A whole program is mapped where its `PT_LOAD` segments say. The stack is the same 64 KiB region,
and the initial stack is a SysV AMD64 vector: argc, argv with `image` first, a null terminator for
an empty envp, and fourteen auxiliary pairs ending in `AT_NULL`. The auxiliary vector matches
`native/guest-exec.c`, with `AT_PHENT` as the page size, `AT_PHDR` at the image base plus the header
offset, `AT_ENTRY` at the entry point, and `AT_RANDOM` pointing at sixteen zero bytes.

## Memory model

Guest virtual addresses are 32 bits wide and split into 4 KiB pages. A page either names a host
frame and a permission set, or is absent. An absent page is a guard page, so there is no separate
guard record to keep in sync.

Three properties are enforced in the page table:

- A page is never writable and executable at the same time. A mapping or protection request that
  would produce one is refused with `write-xor-execute`.
- The pages a loader leaves out fault on any access. That covers the page below the code, the page
  below the stack, and the page after the input.
- A range registered as BSS gets no frame until the guest touches it. The frame it then gets is
  zero, which is where BSS bytes come from.

The frame pool holds 512 frames of 4 KiB.

## Instruction set

The set covers 37 x86-64 mnemonics used across the repository's scalar catalog bundles
(`catalog/*/*/x86_64/code.hex`), documented listings, and `test/elf-fixture.ts`.

The ALU block in its register, memory, and immediate forms, `mov` in every width, `movzx`, `movsx`,
`movsxd`, `movabs`, `lea`, `test`, `xchg`, `inc`, `dec`, `neg`, `not`, `mul`, `imul` in its one,
two, and three operand forms, `div`, `idiv`, `shl`, `shr`, `sar`, `rol`, `ror`, the sixteen
conditions for `jcc` in both encodings, `cmovcc`, `jmp`, `call`, `ret`, `leave`, `push`, `pop`,
`cdqe`, `cdq`, `syscall`, and `cpuid`.

`cpuid` advertises the integer baseline. Leaf 1 reports FPU, CX8, CMOV, FXSR, SSE, and SSE2 in EDX,
and reports nothing in ECX, so there is no SSE3, SSSE3, SSE4, POPCNT, AVX, FMA, or XSAVE. Leaf
`0x80000001` reports long mode and NX.

Anything outside the set is refused as `illegal-instruction`, including the `rep` and `lock`
prefixes.

## Tests

`zig build test` runs unit tests covering decoder forms, arithmetic flags, divide faults, `cpuid`
bits, the step budget, guard pages, demand-zero allocation, W^X refusals, ELF mapping and BSS, raw
leaf entry state, the input guard, and the SysV stack.

`node --test test/core.test.ts` runs end-to-end tests covering `xor.elf`, catalog bundles,
static-PIE relocation, `argc`/`argv` and auxiliary vectors, documented leaf examples, fault
fixtures, step budgets, and `cpuid` feature bits.

## Host loader

`ts/loader.ts` stages bytes through `zl_alloc`, calls the loaders, and runs `runProgram` to answer
syscalls and stop on return, fault, exit, or the step budget. A syscall handler receives the number,
the six argument registers, and the emulator, and replies with a value for RAX or `{ exit }`.

`ZlEmu.load` accepts wasm bytes, a path, or a URL, so the same module runs under Node and in a
browser.

Two limits apply: guest addresses stop at 4 GiB, and one module holds one machine, so a host
running two programs at once instantiates two modules.
