# Contributing to zerolang

## Change a program

Start with `intent.md`. Describe the behavior and edge cases in the present tense. Ask the agent
to write the machine code directly or use a verified catalog routine unchanged. Do not generate
instructions with a compiler, assembler, macro, or script.

Get approval for the `intent.md` diff in a separate commit before changing tests or bytes.
Include the test diff and the results in the pull request for a behavior change. If a routine has a proof, include the spec diff and the new verdict.

## Build the tools

These commands build `zero` and its Linux helper, not the programs they check.

Requirements: Node.js 24, `pnpm`, and `clang`. On macOS, use the Xcode Command Line Tools.
On Linux, also install `lld` (Debian/Ubuntu: `apt-get install clang lld`).

```sh
git clone https://github.com/vercel-labs/zerolang
cd zerolang
pnpm install
pnpm run build          # builds dist/zero (and dist/guest-exec on Linux)
install -m 0755 dist/zero ~/.local/bin/zero
install -m 0755 dist/guest-exec ~/.local/bin/guest-exec  # Linux only
zero --help
```

## Tests and checks

```sh
pnpm run typecheck           # tsc, no emit
pnpm run check:experimental  # verify experimental isolation
pnpm run test:node           # suites against Node
pnpm run test:strict         # suites against dist/zero
pnpm run test:parity         # fails on any Node vs. dist/zero disagreement
pnpm test                    # test:node, test:strict, and test:parity in sequence
pnpm run test:crosscheck     # Zydis differential tests (requires libzydis-dev)
```

## Pull requests

- Keep changes within the static subset accepted by `scriptc --strict`, and ensure Node and
  `dist/zero` agree under `pnpm run test:parity`.
- Update `docs/artifact-contract.md` or `docs/wasm-contract.md` in the same change when altering
  exit codes, JSON payload fields, digest inputs, or range records.
- Do not commit generated executables, build artifacts, benchmark run directories, or receipts.
