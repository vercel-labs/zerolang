---
name: zerolang-programs
description: Write a new zerolang program, or change one, as hex bytes in a project range. Use when the task names zerolang, a zerolang project, a leaf, `leaf_main`, a range, an `app` image, or a `zero` command, and when authoring or editing machine-code bytes for one.
---

# Writing a zerolang program

A zerolang program is one executable `app` image plus `intent.md`, `tests/public.json`, and a
receipt. The program's logic is hex bytes in a named range. This skill covers the commands and the
rules that decide whether the verifier accepts those bytes.

Read `docs/content/docs/writing-a-program.mdx` in the repository for the full page. The normative
document is `docs/artifact-contract.md`.

## The loop

```sh
zero new <dir>                    # skeleton with a verified starter leaf
zero verify-leaf --file leaf.hex  # parse, decode twice, prove the subset
zero run-leaf --code-hex "31 c0 c3" --stdin-hex 616263      # run one case
zero write --project <dir> --range leaf_main --leaf-file leaf.hex \
  --intent-file intent.md --tests-file tests.json
zero test --project <dir>
```

`zero write` publishes the bytes, intent, and public cases as one revision and runs every case
first. The first write over the skeleton replaces its placeholder intent and cases; after that
revision both are frozen, and every later change is `zero edit` with `--offset`, `--expected`, and
`--new`, which replaces a span of equal length and keeps them.

Never assemble, generate, or patch instruction bytes with a script. Write the hex, and let the
verifier decide.

## The ABI

| Register | On entry | On return |
| --- | --- | --- |
| `rdi` | input pointer, read-only | unchanged |
| `rsi` | input length, 0 to 4096 | unchanged |
| `rax` | undefined | the integer the program returns |

The template image carries no envelope: nothing in it reads stdin, prints, or exits yet. The leaf
returns its value in `rax` and the verifier proves every path reaches `ret`.

## Rules the verifier enforces

- At most 128 bytes, and every path ends in `ret`.
- Every instruction is reachable from offset 0. Trailing bytes after the last `ret` are refused.
- One loop counter per loop, written once in the body with `inc`, `dec`, `add`, `sub`, or `lea`, a
  nonzero constant step that cannot wrap.
- A back edge is legal only under a guard that compares that counter with `rsi` or a constant.
- Input reads go through the pointer plus the counter, and the counter must be provably below the
  length at the read.
- Only the red zone for locals: `[rsp-128]` to `[rsp-1]`. `push` and `pop` may name only `rbx`,
  `rbp`, `r12` to `r15`, and must balance on every path.
- Refused outright: `syscall`, `int`, indirect jumps and calls, SIMD encodings, segment prefixes,
  `lock`, `rep`, and anything outside the v1 scalar subset.

## Shape that verifies

Counting bytes equal to a constant, with the loop guard and the read the proof expects:

```text
0000: 31 c0            ; xor eax, eax
0002: 48 85 f6         ; test rsi, rsi
0005: 74 16            ; jz 001d
0007: 31 d2            ; xor edx, edx
0009: 0f b6 0c 17      ; movzx ecx, byte [rdi+rdx]
000d: 80 f9 0a         ; cmp cl, 0x0a
0010: 75 03            ; jne 0015
0012: 48 ff c0         ; inc rax
0015: 48 ff c2         ; inc rdx
0018: 48 39 f2         ; cmp rdx, rsi
001b: 72 ec            ; jb 0009
001d: c3               ; ret
```

Change the byte at offset 15 to count a different value. Keep branch displacements correct when an
instruction changes length: a relative jump counts from the byte after the jump.

For a decimal number, multiply the accumulator by ten and add each digit
(`48 6b c0 0a`, `48 01 c8`). For a maximum, compare the byte with the accumulator and move it when
it is larger (`48 39 c1`, `76 03`, `48 89 c8`).

## The catalog

`catalog/core/` holds verified routines, each with `contract.json` (ABI, memory, side effects,
termination), `manifest.json` (file digests), and an `x86_64/` folder holding `code.bin`,
`code.hex`, `convention.md`, and `proof-card.md`, beside the tests and the intent:

```sh
zero catalog validate --dir catalog/core/find_byte@0.0.0
```

`find_byte@0.0.0` returns the index of the first byte equal to the constant its convention card
names in `rdx`. Copy a routine's bytes into your leaf unmodified and change only the offsets its
convention card names.

## Common refusals

| Code | Fix |
| --- | --- |
| `undecodable` | The encoding or a branch displacement at that offset is wrong |
| `edge-into-trap` | End every path with `ret` |
| `non-monotone-back-edge` | One counter, one write, constant step |
| `missing-bound-guard` | Compare the counter with `rsi` or a constant before the back edge |
| `illegal-memory-access` | Read through `rdi` plus the bounded counter |
| `stack-imbalance` | Balance `push` and `pop` on every path |
| `capacity-overflow` | The bytes exceed 128, or an `edit` changed length |
| `case-failed` | The value in `rax` is not the number the case expects |
