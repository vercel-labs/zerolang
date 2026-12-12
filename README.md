# zerolang

zerolang is a development system for programs written directly as hex machine code. The executable
is the program: there is no source language, no compiler, no assembler, and no linker. The artifact
contract defines how a verifier checks the whole image before a change is accepted.

A zerolang program is one executable file named `app`, plus the records that describe what it must do
and what was verified:

- `intent.md` records the behavior, the non-goals, the resource limits, and the ruling made wherever
  the intent was ambiguous.
- `tests/public.json` holds literal cases: the input bytes as hex, the expected stdout bytes, the
  exit status, and the limits. It contains no expressions, no scripts, and no test framework.
- `receipt.json` is the verifier's authenticated record of an accepted image.

## Program format

The v1 contract fixes the shape of an image and the writes that may change it.

- **Target:** Linux `x86_64`, static PIE ELF64, no dynamic imports, and a non-executable stack.
- **Ranges:** authored code lives in named byte ranges of a pinned envelope. Each range has a fixed
  entry address and a fixed capacity, so an edit replaces bytes in place and moves nothing else in
  the program. A leaf is at most 128 bytes of scalar or single-bounded-loop logic.
- **Envelope:** reads up to 4096 bytes from stdin, calls one leaf, prints the returned integer in
  decimal on stdout, and exits. The envelope owns the process boundary; the leaf owns the
  computation.
- **Leaf ABI:** `rdi` is the input buffer, `rsi` is its length, and `rax` carries the result.
- **Writes:** one equal-length byte replacement at a declared offset, with the expected old bytes
  supplied by the author. No relocation, no branch relaxation, and no growth past the range
  capacity.

Hex is the source view, framed by decoded instruction: one instruction per line, its byte offset,
and an optional comment after `;`. The verifier parses only the hex bytes and discards everything
after `;`, so a comment never assembles into the program.

```text
0000: 31 c0          ; xor eax, eax
0002: 31 c9          ; xor ecx, ecx
0004: 48 39 f1       ; cmp rcx, rsi
0007: 73 0b          ; jae 0014
0009: 0f b6 14 0f    ; movzx edx, byte [rdi+rcx]
000d: 01 d0          ; add eax, edx
000f: 48 ff c1       ; inc rcx
0012: eb f0          ; jmp 0004
0014: c3             ; ret
```

This 21-byte leaf sums the bytes of its input. It has one checked bound (`rcx < len`) and monotone
progress on the back edge (`inc rcx`), which is the only loop shape v1 accepts.

## Verification

The contract requires the verifier to reject any fact it cannot prove. On every write it checks:

- the pinned envelope digest, the segment permissions, and every byte outside the declared span;
- the used region, decoded twice: by the built-in allowlist decoder and by an independent external
  decoder, where a disagreement on an instruction boundary, a length, or an opcode class rejects the
  candidate and a missing oracle fails closed;
- the v1 scalar subset, which excludes `syscall`, `int`, indirect jumps, SIMD encodings, overlapping
  instructions, and loops without a checked bound;
- memory access, which stays inside the input buffer and the leaf's own bounded stack frame;
- behavior in a disposable guest with no network and limits enforced from outside the guest, against
  the public cases, the evaluator's hidden vectors, and prior regression cases.

Publication is atomic. An accepted image becomes an immutable revision with a fresh `receipt.json`,
and a transaction whose base digest no longer matches the current revision fails without side
effects. The [artifact contract](docs/artifact-contract.md) is the normative document for all of
this, including the two operations a client uses: `observe` for read-only inspection and `edit` for
the single write shape above.

## Repository layout

- `src/` holds `zerolang-eval`, the evaluator. It reports its version, its target profile, and the
  contract revision, and it builds with `scriptc --strict` as well as running under Node.
- `test/` holds the suite for the evaluator and the differential parity check.
- `docs/` holds the artifact contract and the website served at
  [zerolang.ai](https://zerolang.ai).
- [`AGENTS.md`](AGENTS.md) holds the contributor rules. The one that outranks the others: zerolang
  artifacts contain no generated code, so nothing in this repository may assemble, synthesize, or
  rewrite the bytes of a program.

## Install

The install script places the evaluator in a directory of its own without root, then prints the
command to add it to `PATH`:

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

| Variable           | Default           | Effect                                       |
| ------------------ | ----------------- | -------------------------------------------- |
| `ZEROLANG_VERSION` | `0.10.0`          | Version to install                           |
| `ZEROLANG_PREFIX`  | `$HOME/.zerolang` | Install directory; the command lands in `bin` |

## Build from source

Requirements: Node.js 24 or newer, `pnpm`, and `clang` plus `lld` (the `scriptc` build links with
them; on Debian and Ubuntu: `apt-get install clang lld`).

```sh
pnpm install
pnpm run typecheck      # tsc, no emit
pnpm run build          # scriptc build --strict src/index.ts -o dist/zerolang-eval
pnpm run test:node      # the suite against the Node build
pnpm run test:strict    # the same suite against dist/zerolang-eval
pnpm run test:parity    # Node and the scriptc binary on identical cases
pnpm test               # all three
```

CI fails when the Node build and the shipped binary disagree on exit status, JSON payload, or
diagnostic.

## What runs today

`zerolang-eval` reports its version and usage:

```sh
$ node src/index.ts --version --json
{"name":"zerolang-eval","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}
```

`--help` prints the usage text, and each command accepts `--json` for clients. An unknown command
exits with status 2 and prints one JSON line on stderr.

The decoders, the leaf verifier, the isolated host runner, and the benchmark harness are not in this
tree. `observe` and `edit` are defined in the contract and have no implementation here. This
repository does not claim that they work.

## Documentation

The website in `docs/` is served at [zerolang.ai](https://zerolang.ai).

- [`docs/artifact-contract.md`](docs/artifact-contract.md) is the normative contract for `app`,
  `intent.md`, `tests/*.json`, `receipt.json`, `observe`, and `edit`.

## Safety

zerolang executes machine code that an author wrote. Treat every candidate as hostile: run it in a
disposable, network-free guest with limits enforced from outside, and never expose production data,
credentials, or infrastructure to it. The isolated guest is a testing boundary, not a runtime that
programs link against. A zerolang executable run directly on a desktop is not sandboxed.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
