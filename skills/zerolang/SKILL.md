---
name: zerolang
description: Write and change zerolang programs as hex bytes with the zero CLI. Use when a task names zerolang, a zerolang project, a leaf, a range, a catalog bundle, or a zero command.
---

# zerolang

A zerolang program is a program image whose logic is authored as hex bytes. There is no source
language, compiler, assembler, or linker, so an instruction sequence is written out and the verifier
decides whether it is accepted.

## Read the installed help first

```sh
zero --version --json    # version, target, and leaf ABI
zero --help              # every command this build answers to
```

The help text comes from the installed binary, so it names the commands and flags that exist in the
version you are driving. Read it before writing a command line.

## Two commands that start a task

```sh
zero new <dir>                  # a skeleton project with a verified starter leaf
zero verify-leaf --file <leaf>  # check authored bytes, and print the refusal when they are wrong
```

`zero new` reports the range it created and the next command to run. The project loop, the leaf ABI,
the catalog, and the refusal codes are in the documentation at https://zerolang.ai/docs, starting
with the writing guide at https://zerolang.ai/docs/writing-a-program.

## Rules the tool enforces

- The bytes are the program. Never assemble, generate, or patch instruction bytes with a script.
- A refusal names a code and an offset. Read both, change the bytes, and verify again.
- A catalog routine is copied unmodified. Change only the offsets its convention card names.
