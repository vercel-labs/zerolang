# Phase 0 Calibration Pilot Harness (`bench/catalog-stdlib/`)

Preregistered Phase 0 evaluation manifest, offline discovery query suite, statistical scorer, and known-good reference leaves for scaling `catalog/` into a bounded machine-code standard library.

## Measurement status

- **Live agent baseline (Arm A / Arm S / Arm B tokens, wall-clock, pass rate, reuse):** `not measured`.
- **Known-good reference verification (`verify-refs`) and offline mock A/A harness (`--mode aa --provider mock`):** verified in CI via `test/bench-catalog-stdlib.test.ts`.

## Commands

```sh
node bench/catalog-stdlib/runner.ts --mode verify-refs
node bench/catalog-stdlib/runner.ts --mode aa --provider mock
node --test test/bench-catalog-stdlib.test.ts
```

## Accounting & anti-gaming rules

- Full-budget failure charging; tasks where the control arm completes fewer than 50% of runs are marked `not_estimable_censored` on ratio metrics and scored on pass-rate delta alone (never computing speed multipliers off timeout caps).
- Catalog reuse counts only green runs with `executed_catalog_bytes > 0` (excluding unused placements and trap padding).
- Negative controls (`P0-C01` absent-match, `P0-C02` incompatible-target) use a `1.10×` non-inferiority margin on the task-clustered paired bootstrap 95% CI.
- Live run logs and private hidden oracles stay strictly outside git.
