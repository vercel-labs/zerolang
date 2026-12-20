# Linux CLI Examples

Hand-authored x86-64 Linux static PIE ELF64 executables written directly in instruction-framed hex (`src/x86_64/<tool>.hex`), each laid out as a `zerolang-manifest-v2` program (`manifest.json`, `intent.md`, `src/<arch>/`, and `tests/`). Every byte in each `.hex` file — both the 176-byte static PIE `W^X` ELF64 header (`PT_LOAD` `PF_R|PF_X` + `PT_GNU_STACK` `PF_R|PF_W`) and all x86-64 instructions — is authored directly without any compiler, assembler, or code generator.

## Byte counts

| Tool | Total ELF64 bytes | Code bytes | Header bytes | Reference oracle |
| ---- | ----------------: | ---------: | -----------: | ---------------- |
| `yes` | 352 | 176 | 176 | GNU coreutils `yes` |
| `sleep` | 580 | 404 | 176 | GNU coreutils `sleep` |
| `uname` | 732 | 556 | 176 | GNU coreutils `uname` |
| `whoami` | 601 | 425 | 176 | GNU coreutils `whoami` |
| `seq` | 970 | 794 | 176 | GNU coreutils `seq` |
| `tee` | 618 | 442 | 176 | GNU coreutils `tee` |
| `tr` | 1200 | 1024 | 176 | GNU coreutils `tr` |
| `cut` | 1507 | 1331 | 176 | GNU coreutils `cut` |
| `sort` | 1524 | 1348 | 176 | GNU coreutils `sort` (`LC_ALL=C`) |
| `uniq` | 1062 | 886 | 176 | GNU coreutils `uniq` |
| `nl` | 1453 | 1277 | 176 | GNU coreutils `nl` |
| `rev` | 741 | 565 | 176 | util-linux `rev` |
| `mkdir` | 952 | 776 | 176 | GNU coreutils `mkdir` |
| `rm` | 878 | 702 | 176 | GNU coreutils `rm` |
| `touch` | 699 | 523 | 176 | GNU coreutils `touch` |
| `ln` | 944 | 768 | 176 | GNU coreutils `ln` |
| `dirname` | 586 | 410 | 176 | GNU coreutils `dirname` |
| `printenv` | 626 | 450 | 176 | GNU coreutils `printenv` |
| `tac` | 902 | 726 | 176 | GNU coreutils `tac` |
| `echo` | 825 | 649 | 176 | GNU coreutils `echo` |
| `cat` | 703 | 527 | 176 | GNU coreutils `cat` |
| `wc` | 1901 | 1725 | 176 | GNU coreutils `wc` |
| `ls` | 1764 | 1588 | 176 | GNU coreutils `ls` |

## Verification and current gap

The merged `zerolang-eval verify-leaf` verifier checks 128-byte v1 leaves (which exclude `syscall`, writable memory outside the red zone, and ELF images). Full-program static verification for syscall-bearing standalone ELF64 executables is not yet implemented in `zerolang-eval`.

Until a full-program verifier exists, `examples/_harness.ts` checks every example on each test run by:

1. Parsing `src/x86_64/<tool>.hex` verbatim with `src/verify/parse-hex.ts` (`parseHexInput`).
2. Validating the 176-byte static PIE ELF64 header (`ET_DYN`, `EM_X86_64`, `PT_LOAD` `PF_R|PF_X` with no `PF_W`, `PT_GNU_STACK` `PF_R|PF_W`, exact `p_filesz`).
3. Cross-checking 100% of the code bytes with two independent decoders — GNU `objdump` and LLVM `llvm-mc --disassemble` — requiring exact agreement on instruction count, offsets, lengths, bytes, and normalized mnemonics, and refusing disallowed instructions (`int`, `hlt`, `ud2`, `sysenter`, `rdtsc`, `lock`).
4. Executing the raw parsed ELF64 image and comparing stdout, stderr, exit codes, and filesystem side effects against GNU coreutils (and util-linux for `rev`).

## Running the suite

```sh
zero catalog validate --dir examples/<tool>
zero test --scripts --dir examples/<tool>
node --test examples/*/*.test.ts examples/*/tests/*.test.ts
```
