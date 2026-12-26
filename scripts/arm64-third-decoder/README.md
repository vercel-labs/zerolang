# AArch64 third-decoder cross-check

Development and CI check that decodes the same 4-byte AArch64 (A64) instruction words with
`llvm-mc --disassemble -triple=aarch64-linux-gnu -mattr=+all` and reports every encoding
`src/verify/decode-arm64.ts` accepts that `llvm-mc` rejects, flags as potentially undefined,
or reads differently. Nothing under `src/` imports these modules, so the shipped binary has
no LLVM dependency.

## Install

```sh
# Debian and Ubuntu
sudo apt-get install llvm

# macOS
brew install llvm
```

Set `ZEROLANG_ARM64_THIRD_DECODER` to an explicit `llvm-mc` binary path if it is not on `PATH`.

## Commands

```sh
pnpm run test:arm64-crosscheck      # unit tests, corpus check, and 10,000-word fuzz run
pnpm run crosscheck:arm64-corpus    # every AArch64 .hex file under catalog/
pnpm run crosscheck:arm64-fuzz      # 50,000 generated A64 words (mixed mode)
```

Direct fuzz invocation:

```sh
node scripts/arm64-third-decoder/fuzz.ts --count 200000 --seed 7 --mode mixed
```

Exit status is `0` when every compared instruction agrees, `1` on any disagreement, and `2`
when `llvm-mc` is unavailable.
