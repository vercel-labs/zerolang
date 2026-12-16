# Third decoder cross-check

A development and CI check that decodes the same bytes with an outside decoder, Zydis,
and reports every instruction our decoder accepts that Zydis rejects or reads
differently. It is not part of `zero`: nothing under `src/` imports these modules, and
the shipped binary gains no dependency.

## What is compared

For every byte string our decoder accepts:

- the number of instructions, and each instruction's start offset and length;
- the opcode class, through the same mnemonic mapping the verifier's own cross-check
  uses;
- every explicit operand: register identity and width, including which byte half of a
  register (`al` and `ah` are different storage), memory base, index, scale,
  displacement and width, immediate values our decoder states, and the absolute
  target of a direct branch.

A byte string our decoder refuses is not compared: there is no decode to check. A byte
string it reads is compared, whether or not the frozen leaf profile would accept it.
The decoder and the profile are separate decisions, so the decoder reads `syscall`, the
one-operand multiply and divide forms, `xchg`, `cdq`, `cqo`, `cwd`, every `push` and
`pop`, and the baseline SSE and SSE2 forms, while the frozen leaf profile refuses them.

Three differences are not compared, because our decoder does not state the fact:

- the displacement and scale of a `lea` address (our decoder names the address
  registers but does not record the address as a memory operand);
- a 64-bit `mov` immediate that does not fit exactly in a double (our decoder states
  no value rather than a rounded one);
- operands Zydis models as implicit and hides: the accumulator of an accumulator form
  (`add al, 1`), the shift count (`shl bh, 1`, `shl al, cl`), the accumulator of an
  `xchg` through opcode 90, and the ModRM register of a multi-byte `nop`.
- XMM register operand widths: our decoder always states `xmm0`..`xmm15` at their
  128-bit register width, while Zydis states the accessed lane width (32, 64, or 128
  bits) on scalar and half-vector SSE forms. XMM register identity and memory operand
  widths are still compared verbatim.

## Install

The oracle is a small C program in `native/xoracle/xoracle.c` linked against Zydis. It
is compiled on first use into `.third-decoder/`, which is ignored by git.

```sh
# Debian and Ubuntu
sudo apt-get install libzydis-dev

# macOS
brew install zydis
```

Set `ZEROLANG_THIRD_DECODER` to the path of a prebuilt `xoracle` binary to skip the
build.

## Run

```sh
pnpm run test:crosscheck          # the harness's own tests, including a 5,000-case run
pnpm run crosscheck:corpus        # every leaf in the tree
pnpm run crosscheck:fuzz          # 200,000 generated encodings
pnpm run crosscheck:fuzz:long     # 10,000,000 generated encodings
```

The fuzz target also takes its arguments directly:

```sh
node scripts/third-decoder/fuzz.ts --count 1000000 --seed 7 --mode structured
node scripts/third-decoder/fuzz.ts --count 1000000 --mode random --report findings.json
```

Modes are `mixed` (nine structured encodings per random one), `structured` (prefixes,
REX, ModRM/SIB, displacements, immediates, and the opcodes the profile refuses) and
`random` (uniform bytes). A run is reproducible from its seed, count and mode.

Exit status is 0 when every compared instruction agrees, 1 when a disagreement was
found, and 2 when the harness itself could not run.

## Reading a disagreement

Each line names the field that differs and both readings:

```text
82 c0 01: we decode 1 instruction(s) (add al (8 bits), immediate 1), the outside decoder rejects the bytes
at offset 0 (48 b8 ff ff ff ff ff ff ff ff) operand 2: we name immediate 0, the outside decoder names -1
```

Fields are `instruction-count`, `offset`, `length`, `opcode`, `operand-count`,
`operand`, `target`, and `outside-rejects`. A disagreement is one of:

- **our bug**: our decoder reads bytes in a way no reference decoder does. Fix it in
  the decoder and add a fixture.
- **outside decoder bug**: Zydis reads bytes differently from the documentation and
  from the other decoders. Record it, and do not change our decoder.
- **intended policy difference**: the difference follows from the leaf contract, not
  from a misreading. Record the reason next to the encoding rather than weakening the
  check.

## The oracle

`native/xoracle/xoracle.c` reads one hex byte string per line from the file named on
the command line and prints, per case, either `A` and one line per instruction (start,
length, mnemonic, explicit operands) or `R` when the bytes do not decode. The first
line is the Zydis version. The full wire format is in the file's header comment.

Zydis was chosen over Intel XED and Capstone on these measurements:

- **Accuracy.** On 200,000 generated encodings, Zydis, XED and Capstone accepted the
  same byte strings and decoded each one to the same length; the differences were in
  mnemonic spelling (`ret_near`, `call_near`, `ljmp`) and in the register Zydis names
  for a multi-byte `nop`. On hand-written rare forms, Zydis and XED agree, and
  Capstone reads `ud0` and `ud1` with a ModRM byte as two bytes where Zydis and XED
  read three.
- **License.** Zydis is MIT, which is compatible with this repository's Apache-2.0
  license.
- **Install.** `libzydis-dev` is one apt line (4.1.1 on Ubuntu 26.04, 4.0.0 on Ubuntu
  24.04; the oracle builds against both), and macOS packages Zydis through Homebrew.
- **Speed.** The oracle decodes and compares more than 300,000 generated encodings per
  second end to end; a ten-million-case run took 32 seconds on the machine this was
  written on.
