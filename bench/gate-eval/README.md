# Gate 1-4 Agent Evaluation Runner (`bench/gate-eval/`)

Preregistered evaluation harness covering Gate 1 (leaf authoring), Gate 2 (targeted project and multi-routine source edits), Gate 3 (maintenance edits), and Gate 4 (complete program builds with catalog placement).

## Measurement status

- Offline fixture verification (`--mode verify-fixtures`), offline deterministic A/A zero-bias check (`--mode aa --provider mock`), and offline ablation check (`--mode ablate --provider mock`): verified in `test/bench-gate-eval.test.ts`.
- Live AI Gateway measurements across `google/gemini-4-neon` and `openai/gpt-6.3-astra`: `not measured` in git (raw session logs stay outside the repository).

## What each run records

- Input tokens, output tokens, cache read tokens, and cache write tokens per session
- API dollar cost (`cost_usd` with cache pricing and `cost_usd_uncached` at list price) from pinned Vercel AI Gateway per-token rates (`pricing.ts`, overridable via `--pricing-file`)
- End-to-end wall time (`wall_ms`), pass rate per task and per gate, and hidden wrong answers
- Per-sink tool-call breakdown: whole-file reads, error output, skill reads, up-front index reads, and retries
- Paired comparisons formatted as `N× faster/slower`, `N× fewer/more tokens`, and `N× fewer/more dollars` via `bench/catalog-stdlib/scoring.ts`

## Commands

```sh
# Offline checks
node bench/gate-eval/runner.ts --mode verify-fixtures
node bench/gate-eval/runner.ts --suite tools-eval --mode verify-fixtures
node bench/gate-eval/runner.ts --suite tools-capability --mode verify-fixtures
node bench/gate-eval/runner.ts --suite os-cap --mode verify-fixtures
node bench/gate-eval/runner.ts --mode aa --provider mock
node bench/gate-eval/runner.ts --suite tools-eval --mode aa --provider mock
node bench/gate-eval/runner.ts --suite tools-capability --mode ablate --provider mock
node bench/gate-eval/runner.ts --suite os-cap --mode aa --provider mock
node bench/gate-eval/runner.ts --mode ablate --provider mock --ablate-tool cmd:slice

# Live Gate 1-4 evaluation across AI Gateway models
node bench/gate-eval/runner.ts --mode eval --provider gateway \
  --models google/gemini-4-neon,openai/gpt-6.3-astra \
  --gates 1,2,3,4 --reps 3 --out-dir /tmp/gate-eval

# Tool or skill-section ablation (with vs without)
node bench/gate-eval/runner.ts --mode ablate --provider gateway \
  --models google/gemini-4-neon,openai/gpt-6.3-astra \
  --gates 2,3 --reps 3 --ablate-tool cmd:slice --ablate-tool cmd:search \
  --out-dir /tmp/gate-ablate-slice

node bench/gate-eval/runner.ts --mode ablate --provider gateway \
  --models google/gemini-4-neon --gates 1,2 --reps 3 \
  --ablate-skill "section:MCP server" --out-dir /tmp/gate-ablate-skill

# Before vs after comparison across two builds and skill directories
node bench/gate-eval/runner.ts --mode ablate --provider gateway \
  --models google/gemini-4-neon,openai/gpt-6.3-astra \
  --gates 1,2,3,4 --reps 3 \
  --arm-a-name before --arm-a-zero /tmp/before/zero --arm-a-skill /tmp/before/skills/zerolang \
  --arm-b-name after  --arm-b-zero /tmp/after/zero  --arm-b-skill /tmp/after/skills/zerolang \
  --out-dir /tmp/gate-before-after
```

## Ablation selectors

- `--ablate-tool cmd:<subcommand>`: disable a CLI subcommand in the isolated session wrapper
- `--ablate-tool flag:<--flag>`: disable a CLI flag in the isolated session wrapper
- `--ablate-tool block-experimental:<name>` / `enable-experimental:<name>`: block or enable an experimental feature in the wrapper
- `--ablate-skill section:<heading>`: remove any Markdown section matching `<heading>` from `SKILL.md` and `references/*.md`
- `--ablate-skill file:<relpath>`: remove a reference file and its link from the copied skill directory
- `--ablate-skill compact-skill` / `strip-skill`: compact code blocks or omit the skill directory

## Accounting rules

- Failed runs are charged at the preregistered caps; censored tasks below the control completion floor are reported as `not estimable (censored)` rather than extrapolated from timeouts.
- Hidden oracles live in `bench/gate-eval/oracles.ts` and never appear in prompts.
- `--out-dir` inside the repository is refused with exit status `2`.
