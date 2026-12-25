# Phase 0 / Phase 1 Calibration Pilot Harness (`bench/catalog-stdlib/`)

Preregistered evaluation manifest, offline discovery query suite, statistical scorer, known-good reference leaves, hidden differential oracles, and live `fx` calibration runner for scaling `catalog/` into a bounded machine-code standard library.

## Measurement status

- **Known-good reference verification (`verify-refs`) and offline mock A/A harness (`--mode aa --provider mock`):** verified in CI via `test/bench-catalog-stdlib.test.ts` across all 6 tasks and 80+ hidden differential oracle vectors (x86-64 `guest-exec` and built-in AArch64 emulator).
- **Exploratory live pilot (`google/gemini-4-neon`, effort `medium`, `N_pilot = 5`, 90 fresh sessions across Arm A `no_catalog`, Arm S `stock_catalog`, Arm B `candidate_catalog` with `cli/` + `utf8/`):**
  - Target tasks (`P0-T01`..`P0-T04`): Arm B achieved `20/20` green (`0` hidden wrong answers, `100%` executed catalog adoption, `0` authored bytes) vs `19/20` in Arm A and `18/20` in Arm S.
  - **Candidate vs Stock Catalog (30 pairs):** `1.52× faster` wall-clock (95% CI `1.13×`–`1.90×`), `1.23× fewer` total tokens (95% CI `1.00×`–`1.64×`), `+6.7 pp` pass rate (`96.7%` vs `90.0%`), and negative controls at `1.03× fewer` tokens / `1.08× faster`.
  - **Candidate vs No Catalog (30 pairs):** `1.26× faster` wall-clock (95% CI `0.95×`–`1.63×`), `1.57×`–`2.81× fewer` output tokens across all 4 target tasks (`1.93× faster` and `2.81× fewer` output tokens on `P0-T02` `utf8_strict_validate`), and `1.31× more` total tokens overall (`1.70× more` on negative controls) because the flat 112-bundle ephemeral index adds input-token overhead that filtered `zero catalog search` removes.
  - **Variance calibration:** `within_task_log_sigma_tokens = 0.1737`, `within_task_log_sigma_wall = 0.1678`, `recommended_n_conf = 10`.
- **Multi-provider confirmatory wave gate (`>= 2` providers) and live A/A check:** `not measured`.

## Commands

```sh
node bench/catalog-stdlib/runner.ts --mode verify-refs
node bench/catalog-stdlib/runner.ts --mode aa --provider mock
node bench/catalog-stdlib/runner.ts --mode pilot --provider fx --reps 5 --concurrency 6 --out-dir /tmp/catalog-pilot
node --test test/bench-catalog-stdlib.test.ts
```

## Accounting & anti-gaming rules

- Full-budget failure charging; tasks where the control arm completes fewer than 50% of runs are marked `not_estimable_censored` on ratio metrics and scored on pass-rate delta alone (never computing speed multipliers off timeout caps).
- Catalog reuse counts only green runs with `executed_catalog_bytes > 0` (excluding unused placements and trap padding).
- Negative controls (`P0-C01` absent-match, `P0-C02` incompatible-target) use a `1.10×` non-inferiority margin on the task-clustered paired bootstrap 95% CI.
- Live run logs stay strictly outside git (`--out-dir` inside the repository is refused with exit 2).
