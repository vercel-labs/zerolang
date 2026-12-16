# Changelog

## 0.11.0

<!-- release:start -->

### Features

- The decoder reads baseline SSE and SSE2 instructions, with XMM registers and 128-bit operand widths ([#518](https://github.com/vercel-labs/zerolang/pull/518))
- Decoding is separate from the leaf allowlist, so the decoder decodes and the profile decides what a leaf may use, and a refusal names `undecodable` or `opcode-not-allowed` ([#506](https://github.com/vercel-labs/zerolang/pull/506))
- The verifier checks every decoded instruction against a second decoder in the same process, and both decoders refuse an opcode that 64-bit mode does not encode ([#476](https://github.com/vercel-labs/zerolang/pull/476))
- A leaf's byte map gives every byte a source line, and a fault, a refusal, or a profile sample reports the line it landed on ([#498](https://github.com/vercel-labs/zerolang/pull/498))
- `zero run-elf` runs a static ELF64 program at the addresses its headers name ([#502](https://github.com/vercel-labs/zerolang/pull/502))
- `zero profile` maps `perf script` samples to the lines and labels of a hex file ([#501](https://github.com/vercel-labs/zerolang/pull/501))
- `zero lint-offsets` checks rulers and branch-target comments against the bytes, read-only ([#500](https://github.com/vercel-labs/zerolang/pull/500))
- `run-leaf`, `trace-leaf`, and `run-elf` take up to four hardware breakpoints and watchpoints, and each hit reports the registers at the stop, the `dr6` the parent read, and the source line ([#507](https://github.com/vercel-labs/zerolang/pull/507))
- A catalog routine carries a contract, so the verifier checks a direct call into it against the memory it reads and writes, the registers it clobbers, its stack use, and its system calls ([#454](https://github.com/vercel-labs/zerolang/pull/454))
- The catalog adds number, hashing, memory, string, system call, and bump arena routines ([#458](https://github.com/vercel-labs/zerolang/pull/458))
- Catalog routine versions start at 0.0.0 ([#495](https://github.com/vercel-labs/zerolang/pull/495))
- `zero test` and `zero receipt` require trap padding, so every byte after a range's used length up to its capacity is 0xCC ([#497](https://github.com/vercel-labs/zerolang/pull/497))
- The verifier keeps the bound a length guard establishes through the code that follows the guard ([#499](https://github.com/vercel-labs/zerolang/pull/499))
- The verifier proves a leaf that walks a pointer while a counter runs down, and a loop that counts down to zero ([#503](https://github.com/vercel-labs/zerolang/pull/503), [#508](https://github.com/vercel-labs/zerolang/pull/508))

### Fixes

- The guest takes its verdict from the tracer, and every reply records the isolation it used, a user namespace or a Landlock ruleset with no file system access, and at least one of the two holds ([#469](https://github.com/vercel-labs/zerolang/pull/469))
- A trap the guest raises is reported whatever its encoding, including `int $3` and `icebp` ([#469](https://github.com/vercel-labs/zerolang/pull/469))
- The receipt key lives in the evaluator's own home, at `~/.zerolang/key` or the file `ZEROLANG_KEY_FILE` names, and a key file inside a project is ignored ([#474](https://github.com/vercel-labs/zerolang/pull/474))
- The bounds pass refuses a `lea` whose operand is RIP-relative or has no base register ([#490](https://github.com/vercel-labs/zerolang/pull/490))
- A range whose offset plus capacity ends past the 1048576-byte image bound is refused, and a loaded project spec is checked for its shape ([#494](https://github.com/vercel-labs/zerolang/pull/494))
- `zero rollback` and `zero edit` refuse a symlinked working image ([#485](https://github.com/vercel-labs/zerolang/pull/485))

### Documentation and site

- The README, the install page, and the getting-started page are rewritten for the commands in this tree and the release install ([#513](https://github.com/vercel-labs/zerolang/pull/513))
- The verifier docs cover the proof core, calls and contracts, the ISA and the decoders, and the third decoder ([#515](https://github.com/vercel-labs/zerolang/pull/515))
- The program format docs are split, and runtime pages cover whole programs, leaves and tracing, and crash triage ([#511](https://github.com/vercel-labs/zerolang/pull/511))
- The routine catalog is split into four pages ([#514](https://github.com/vercel-labs/zerolang/pull/514))
- The examples page is expanded and a benchmarks page is added ([#516](https://github.com/vercel-labs/zerolang/pull/516))
- The home page shows interactive figures and measured data, and the speed comparisons to C are removed ([#509](https://github.com/vercel-labs/zerolang/pull/509), [#473](https://github.com/vercel-labs/zerolang/pull/473), [#475](https://github.com/vercel-labs/zerolang/pull/475), [#510](https://github.com/vercel-labs/zerolang/pull/510))
- The docs sidebar is grouped and two documentation components are added ([#505](https://github.com/vercel-labs/zerolang/pull/505))
- The site uses the new tagline ([#496](https://github.com/vercel-labs/zerolang/pull/496))
- The artifact contract, the docs, and the site use one set of terms for machine code and static linking ([#478](https://github.com/vercel-labs/zerolang/pull/478))

### Builds and releases

- `install.sh` installs the release binary: it detects the platform, downloads the matching asset and `CHECKSUMS.txt`, checks the SHA-256 digest, installs `zero` and the Linux guest helper, and builds from source only when `ZEROLANG_REF` is set ([#470](https://github.com/vercel-labs/zerolang/pull/470))
- The release body is the version's entry in `CHANGELOG.md`, taken from between its release markers, and the workflow refuses an entry that is missing, empty, or without a Contributors section ([#504](https://github.com/vercel-labs/zerolang/pull/504))
- The macOS release binaries are built on `macos-latest` ([#472](https://github.com/vercel-labs/zerolang/pull/472))
- The decoder is cross-checked against Zydis in CI ([#484](https://github.com/vercel-labs/zerolang/pull/484))
- scriptc is upgraded to 0.6.0 ([#517](https://github.com/vercel-labs/zerolang/pull/517))

### Contributors

- @ctate

<!-- release:end -->

## 0.10.0

### Features

- `zero` is one binary that serves the project commands and the leaf commands `verify-leaf`, `run-leaf` and `trace-leaf` ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero create` writes a project and publishes its first revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero observe` reads a range, its capacity and the receipt digest ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero edit` replaces bytes in a range and verifies the result before it publishes the revision ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero test` verifies every range and runs its public cases ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero revisions` lists the stored revisions, and `zero rollback` points a project at an earlier one ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- `zero receipt` checks the current receipt against the project's artifacts ([#463](https://github.com/vercel-labs/zerolang/pull/463))
- The v1 artifact contract defines a program as hex bytes plus an intent file, with no compiler, assembler or linker ([#461](https://github.com/vercel-labs/zerolang/pull/461))
- The leaf verifier reads a leaf's control-flow graph once, with interval bounds and flag facts, and refuses a leaf that breaks a rule ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- Leaves run in an isolated guest with capped limits, after the verifier accepts them ([#453](https://github.com/vercel-labs/zerolang/pull/453))
- The artifact contract documents the host command surface ([#465](https://github.com/vercel-labs/zerolang/pull/465))

### Fixes

- Flag facts keep byte-half identity, so a high-byte read no longer clears a fact it should keep ([#460](https://github.com/vercel-labs/zerolang/pull/460))
- The verifier keeps operand widths and signed bounds through partial writes and narrow counters ([#450](https://github.com/vercel-labs/zerolang/pull/450))
- The install script resolves a relative `ZEROLANG_PREFIX` before it changes directory ([#452](https://github.com/vercel-labs/zerolang/pull/452))

### Documentation and site

- The docs site describes what runs today, with a getting-started path and a measurements page ([#452](https://github.com/vercel-labs/zerolang/pull/452), [#464](https://github.com/vercel-labs/zerolang/pull/464))
- Every leaf example in the docs runs as a test ([#457](https://github.com/vercel-labs/zerolang/pull/457))
- The README states what a zerolang program is and what the verifier accepts ([#451](https://github.com/vercel-labs/zerolang/pull/451))
- The homepage has a new headline and subtitle, and the README badges are restored ([#466](https://github.com/vercel-labs/zerolang/pull/466), [#462](https://github.com/vercel-labs/zerolang/pull/462))
- The docs site uses Vercel Labs style social images ([#468](https://github.com/vercel-labs/zerolang/pull/468), [#471](https://github.com/vercel-labs/zerolang/pull/471))

### Builds and releases

- The release builds the binaries for Linux x64 and arm64 on glibc and musl, macOS arm64 and x64 and Windows x64, plus the static Linux guest helper, and publishes `CHECKSUMS.txt` beside them ([#467](https://github.com/vercel-labs/zerolang/pull/467))

### Contributors

- @ctate
- @Railly

New contributors: @Railly made their first contribution in [#433](https://github.com/vercel-labs/zerolang/pull/433).
