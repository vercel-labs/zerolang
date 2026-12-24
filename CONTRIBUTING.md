# Contributing to zerolang

## Build from source

Requirements: Node.js, `pnpm`, `clang`, and `lld` (Debian/Ubuntu: `apt-get install clang lld`).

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
