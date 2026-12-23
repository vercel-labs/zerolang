# Catalog-upgrade benchmark

A preregistered gate for the catalog upgrade work. `manifest.json` fixes the tasks,
controls, models, session count, budgets, seed, and reporting rules before any run. A
run that changes them is a new run, never an edited result (`docs/gates.md`).

## Design

- **Cells:** every task × control × model × session. `sessions_per_cell` is 3 and
  `min_models` is 2, so a full run is at least 3 fresh sessions per model per cell.
- **Controls:** `no-catalog` (stock baseline with no catalog), `stock-catalog`
  (unmodified main catalog, no discovery surface), and `upgraded-catalog` (the catalog
  and discovery surface under test).
- **Tasks:** multi-range composition, a 64 KiB placed ELF, a `.rodata` math and image
  call, a SIMD kernel, an AArch64 leaf, a `wasm32` leaf, an absent-match lookup, and an
  incompatible-target refusal.
- **Accounting:** every attempt is charged at its full budget, failures and retries
  included. No metric is computed on survivors alone. Token deltas are reported and
  never gated, because run-to-run spread inside one arm exceeded the measured
  single-run deltas in the prototype and in the three-session replication.

## Run it

```sh
node bench/catalog-upgrade/run.ts --validate
node bench/catalog-upgrade/run.ts --provider mock --out .bench/catalog-upgrade
```

`--validate` checks the manifest and prints the cell count. The offline mock provider is
deterministic from (seed, model, control, task, session), so the harness runs in CI with
no network access. A real provider implements `ModelProvider` from `run.ts` and reports
input tokens, output tokens, cost, wall time, authored bytes, catalog bytes, pass state,
and hidden wrong answers for every attempt.

## Output

- `.bench/catalog-upgrade/run.jsonl` — one sanitized line per cell. Repository paths,
  credentials, and environment values are removed.
- `.bench/catalog-upgrade/summary.json` — per-arm median, mean, min–max tokens, pass
  rate, mean authored bytes, and catalog bytes.

The harness exits 1 when a run misses the preregistered gates: zero hidden wrong
answers, every cell present, and each arm above the sanity floor for pass rate. Build
outputs under `.bench/` are never committed.
