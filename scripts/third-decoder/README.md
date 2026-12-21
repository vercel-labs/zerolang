# Third decoder cross-check

A development and CI check that decodes the same bytes with Zydis and reports every instruction the
primary x86-64 decoder accepts that Zydis rejects or reads differently. Nothing under `src/` imports
these modules, so the shipped binary has no Zydis dependency.

## Install

The oracle is a small C program in `native/xoracle/xoracle.c` linked against Zydis. It compiles on
first use into `.third-decoder/`, which is ignored by git.

```sh
# Debian and Ubuntu
sudo apt-get install libzydis-dev

# macOS
brew install zydis
```

Set `ZEROLANG_THIRD_DECODER` to the path of a prebuilt `xoracle` binary to skip compiling.

## Quick start

```sh
pnpm run test:crosscheck          # unit tests plus a 5,000-case differential run
pnpm run crosscheck:corpus        # every leaf in the tree
pnpm run crosscheck:fuzz          # 200,000 generated encodings
pnpm run crosscheck:fuzz:long     # 10,000,000 generated encodings
```

The fuzz target also accepts arguments directly:

```sh
node scripts/third-decoder/fuzz.ts --count 1000000 --seed 7 --mode structured
node scripts/third-decoder/fuzz.ts --count 1000000 --mode random --report findings.json
```

Modes are `mixed` (nine structured encodings per random one), `structured` (prefixes, REX,
ModRM/SIB, displacements, immediates, and refused opcodes), and `random` (uniform bytes). A run is
reproducible from its seed, count, and mode.

Exit status is 0 when every compared instruction agrees, 1 when a disagreement is found, and 2 when
the harness cannot run.

## What is compared

For every byte string the primary decoder accepts:

- The number of instructions, and each instruction's start offset and length.
- The opcode class, through the same mnemonic mapping the verifier's own cross-check uses.
- Every explicit operand: register identity and width (including `al` versus `ah`), memory base,
  index, scale, displacement, and width, immediate values the decoder states, and the absolute
  target of a direct branch.

A byte string the primary decoder refuses is not compared because there is no decode to check. A
byte string it reads is compared whether or not the leaf profile accepts it. The decoder and the
profile are separate decisions, so the decoder reads `syscall`, one-operand multiply and divide
forms, `xchg`, `cdq`, `cqo`, `cwd`, every `push` and `pop`, SSE/SSE2, AVX2, and AVX-512 forms, while
a narrower profile may refuse them.

Four differences are excluded because the primary decoder does not state the omitted fact:

- The displacement and scale of a `lea` address (the decoder names the address registers rather than
  recording a memory operand).
- A 64-bit `mov` immediate that does not fit exactly in an IEEE-754 double (the decoder states no
  value rather than a rounded one).
- Operands Zydis models as implicit and hides: the accumulator of an accumulator form (`add al, 1`),
  the shift count (`shl bh, 1`, `shl al, cl`), the accumulator of an `xchg` through opcode `90`, and
  the ModRM register of a multi-byte `nop`.
- XMM register operand widths: the decoder states `xmm0`..`xmm15` at 128-bit register width, while
  Zydis states the accessed lane width (32, 64, or 128 bits) on scalar and half-vector SSE forms.
  XMM register identity and memory operand widths are still compared verbatim.

## Reading a disagreement

Each line names the field that differs and both readings:

```text
82 c0 01: we decode 1 instruction(s) (add al (8 bits), immediate 1), the outside decoder rejects the bytes
at offset 0 (48 b8 ff ff ff ff ff ff ff ff) operand 2: we name immediate 0, the outside decoder names -1
```

Fields are `instruction-count`, `offset`, `length`, `opcode`, `operand-count`, `operand`, `target`,
and `outside-rejects`. Classify each disagreement as one of:

- **Primary decoder bug:** the primary decoder reads bytes in a way reference decoders do not. Fix
  it in the decoder and add a fixture.
- **Outside decoder bug:** Zydis reads bytes differently from the ISA manual and other decoders.
  Record it without changing the primary decoder.
- **Intended policy difference:** the difference follows from the leaf contract rather than a
  misreading. Record the reason beside the encoding rather than weakening the check.

## Oracle notes

`native/xoracle/xoracle.c` reads one hex byte string per line from the file named on the command
line and prints, per case, either `A` and one line per instruction (start, length, mnemonic,
explicit operands) or `R` when the bytes do not decode. The wire format is documented in the file's
header comment.

Zydis was chosen over Intel XED and Capstone based on accuracy (matching XED on rare `ud0`/`ud1`
forms with a ModRM byte), MIT licensing, single-package availability on Debian/Ubuntu and macOS, and
throughput above 300,000 generated encodings per second end to end.
