# zerolang

<p>
  <a href="https://vercel.com/labs#active-experiments"><img alt="Vercel Labs Experiment" src="https://img.shields.io/badge/LABS-EXPERIMENT-0a0a0a.svg?style=for-the-badge&amp;logo=Vercel&amp;labelColor=000000" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/releases/latest"><img alt="Zerolang compiler release" src="https://img.shields.io/github/v/release/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000&amp;label=release" height="28"></a>
  <a href="https://github.com/vercel-labs/zerolang/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/vercel-labs/zerolang.svg?style=for-the-badge&amp;labelColor=000000" height="28"></a>
</p>

zerolang is a development system for programs that are x86-64 machine code, written directly as hex
bytes. The executable is the program: there is no source language, no compiler, no assembler, and no
linker. The artifact contract defines how a verifier checks the whole image before a change is
accepted.

A zerolang program is one executable file named `app`, plus the records that describe what it must do
and what was verified:

- `intent.md` records the behavior, the non-goals, the resource limits, and the ruling made wherever
  the intent was ambiguous.
- `tests/public.json` holds literal cases: the input bytes as hex, the expected stdout bytes, the
  exit status, and the limits. It contains no expressions, no scripts, and no test framework.
- `receipt.json` is the verifier's authenticated record of an accepted image.

## The premise

zerolang assumes that an agent reads and writes all of a program's code. Nothing in a program is a
hand-written body that sits next to generated code: the whole program is the agent's artifact.
Inlining, specialization, and layout are therefore edits to the whole program, and the verifier
checks them like any other edit.

## Program format

The v1 contract fixes the shape of an image and the writes that may change it.

- **Target:** Linux `x86_64`. The verifier requires a statically linked, position-independent ELF64
  executable with no dynamic linking: no `PT_INTERP` and no dynamic section, so the program cannot
  load code from outside itself. The stack is non-executable.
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

The byte view of a program is hex, framed by decoded instruction: one instruction per line, its byte
offset, and an optional comment after `;`. The verifier parses only the hex and discards everything
after `;`, so a comment never assembles into the program.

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

This 25-byte leaf sums the bytes of its input. It returns zero for empty input, keeps one checked
bound (`rdx < len`) on the back edge, and makes monotone progress there (`inc rdx`), which is the
loop shape v1 accepts.

## Verification

The contract requires the verifier to reject any fact it cannot prove. On every write it checks:

- the pinned envelope digest, the segment permissions, and every byte outside the declared span;
- the used region, decoded twice: by the built-in allowlist decoder and by a second
  decoder written separately from it, both in the same binary, where a disagreement on an
  instruction boundary, a length, an opcode class, or a register rejects the candidate
  and a byte either decoder cannot account for fails closed;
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

- `src/` holds `zero`, one command that runs the project tool and the evaluator. It builds with
  `scriptc --strict` and also runs under Node.
- `src/templates/` holds the starting projects `zero new` publishes, as authored bytes and text.
- `catalog/` holds verified routine bundles, each with its contract, manifest, bytes, and proof card.
- `test/` holds the suite for the command and the differential parity check.
- `docs/` holds the artifact contract and the website served at
  [zerolang.ai](https://zerolang.ai).
- [`AGENTS.md`](AGENTS.md) holds the contributor rules. The one that outranks the others: zerolang
  artifacts contain no generated code, so nothing in this repository may assemble, synthesize, or
  rewrite the bytes of a program.

## Download

Prebuilt `zero` binaries are attached to every [release](https://github.com/vercel-labs/zerolang/releases).
Pick the file for your platform:

| Platform | Asset |
| --- | --- |
| Linux, x64 | `zero-linux-x64` |
| Linux, arm64 | `zero-linux-arm64` |
| Linux, x64, musl | `zero-linux-musl-x64` |
| Linux, arm64, musl | `zero-linux-musl-arm64` |
| macOS, arm64 | `zero-darwin-arm64` |
| macOS, x64 | `zero-darwin-x64` |
| Windows, x64 | `zero-win32-x64.exe` |

```sh
curl -fsSL -O https://github.com/vercel-labs/zerolang/releases/latest/download/zero-linux-x64
curl -fsSL -O https://github.com/vercel-labs/zerolang/releases/latest/download/CHECKSUMS.txt
sha256sum --check CHECKSUMS.txt --ignore-missing
chmod +x zero-linux-x64
./zero-linux-x64 --version
```

Rename the file to `zero` and put it on your `PATH`. On macOS, `shasum -a 256 --check` reads the
same `CHECKSUMS.txt`.

On Linux x64, the commands that execute a leaf in the isolated guest, such as `zero test`, need the
helper from the same release: download `guest-exec-linux-x64`, save it as `guest-exec` next to the
`zero` binary, and make it executable. It is a statically linked binary, so it runs on glibc and
musl hosts alike. The helper is x86-64 only today, which matches the v1 target of record: on arm64
Linux the other commands work, and the guest commands report that the helper is missing.

Each asset is built from the tagged commit by [`.github/workflows/release.yml`](.github/workflows/release.yml),
and `CHECKSUMS.txt` lists the SHA-256 digest of every file. To build from source instead, see
[Build from source](#build-from-source).

## Install from source

Build from source to change the tree, or for a platform the release does not cover.

Requirements: Node.js 24 or newer, `pnpm`, and `clang` plus `lld` (the `scriptc` build links with
them; on Debian and Ubuntu: `apt-get install clang lld`).

```sh
git clone https://github.com/vercel-labs/zerolang
cd zerolang
pnpm install
pnpm run build          # builds dist/zero and dist/guest-exec
```

Then put the built binary on your `PATH`:

```sh
install -m 0755 dist/zero ~/.local/bin/zero   # ~/.local/bin must be on PATH
zero --version                               # zero 0.10.0 (linux-x86_64)
```

Any directory on `PATH` works; `/usr/local/bin` is the usual choice for a system-wide copy and needs
write permission there. Keep `dist/guest-exec` next to the binary, because `test` runs public cases
through it.

Development commands:

```sh
pnpm run typecheck      # tsc, no emit
pnpm run test:node      # the suite against the source
pnpm run test:strict    # the same suite against dist/zero
pnpm run test:parity    # Node and the shipped binary on identical cases
pnpm test               # all three
```

CI fails when the Node build and the shipped binary disagree on exit status, JSON payload, or
diagnostic.

## What runs today

`zero` reports its version and usage:

```sh
$ zero --version --json
{"name":"zero","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}
```

`--help` prints the usage text, and each command accepts `--json` for clients. An unknown command
exits with status 2 and prints one JSON line on stderr.

`zero` also carries the project commands. It creates a project, reads a range, replaces bytes inside
it, and records the result as an immutable revision with a receipt:

```sh
$ zero create demo --range leaf_sum:4096:64 --leaf "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3"
$ zero observe --project demo
$ zero edit --project demo --range leaf_sum --offset 13 --expected "48 01 c8" --new "48 01 d0"
```

An edit is verified before it is published: the bytes must match the ones the author expected, the
replacement must keep the range the same length, and the range must still verify as a leaf. A
revision that fails any of those is not stored. `zero receipt` re-derives every digest in the
current receipt and checks its authentication, so a receipt that was edited or written by hand is
rejected. `zero test` verifies every range and runs the public cases in the isolated guest,
comparing the leaf's return with the number each case names. A case that fails stops publication, so
the receipt of every accepted revision records the cases that passed for it.

The decoders, the leaf verifier, the isolated host runner, the project tool, and the receipt store
are in this tree. The pinned envelope and the benchmark harness are not, so a program cannot yet be
built into a runnable executable image here.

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
