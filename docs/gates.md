# Benchmark Gates

A gate is a preregistered experiment: its tasks, seeds, budgets, controls, and pass or
kill thresholds are fixed in git before a run starts. A run that changes them is a new
run, never an edited result. This document defines what each gate measures and what
counts as passing, so that any reader can check a published scorecard against a fixed
rule instead of against a narrative.

All gates are model-agnostic. Every gate runs the same tasks, the same verifier, and
the same hidden suites across multiple frontier model providers, and scores each model
independently on isolated hardware in randomized paired order, with cold and warm runs
reported separately.

## What every scorecard reports

| Axis | Definition |
| --- | --- |
| Pass@1, Pass@3 | Accepted within one attempt, and within three attempts (initial plus at most two repairs) |
| Hidden wrong answers | Candidates accepted but wrong on the evaluator's hidden vectors; must be `0` for any pass |
| Input / output tokens | Summed over every attempt, including failures and retries |
| USD cost | Model calls, context, retries, packing, verification, and failed attempts |
| Wall time | End-to-end per task, including verification and guest execution |
| Artifact bytes | Executable size, and compressed update delta size |
| Model-authored vs. catalog bytes | Reported separately, always |

Accounting rules that apply to every gate:

- Failed attempts are charged at the full fixed budget. No metric is computed on
  survivors alone.
- A speed result is reported as "N× faster" or "N× slower" against the named
  baseline. A bare ratio is not a result.
- Verification cost is charged equally to both sides of a paired comparison.
- Every published number has its raw per-task log archived beside it.

## Model matrix

Each gate runs the same manifest across four providers, with model snapshots pinned by
ID in the manifest before the run:

| Provider | Pinned target |
| --- | --- |
| OpenAI | `openai/gpt-6.3-astra` |
| Anthropic | latest Opus or Fable snapshot |
| Google | `google/gemini-4-neon` |
| DeepSeek | `deepseek/deepseek-v4.1-flash-1017` |

Providers are interchangeable adapters behind one `ModelProvider` interface
(`complete(prompt, budget) -> { text, inputTokens, outputTokens, costUsd, wallMs }`).
The runner and the verifier contain no provider-specific logic. A deterministic
offline mock provider exists so the harness can be exercised in CI without network
access.

**Progression rule:** every model in the matrix is scored and published side by side.
At least one model must clear a gate's thresholds to unlock the work that depends on
it; per-model gaps are reported rather than averaged away.

## Gate 1: can a model write the bytes?

Runs before any envelope packaging or write surface exists. It measures only leaf
authoring.

- **Tasks:** 30 unseen scalar and scan leaves, 10 arithmetic, 10 byte classification,
  and 10 bounded scans, including nontrivial state across iterations and signed and
  unsigned boundaries. Three fresh sessions per task, per model: 90 runs per model.
- **Evaluation:** each candidate is decoded, verified, and executed against exhaustive
  small domains plus 10,000 deterministic seeded vectors per task.
- **Baseline:** the same prompts authored as optimized C outside zerolang, per model.
- **Format study:** the default instruction-framed hex view is compared against the
  same view without `;` comments, spaced hex pairs, and decimal byte arrays, measuring
  tokens and Pass@3 without changing the default.
- **Pass:** at least 81 of 90 accepted within three attempts, at least 24 of 30 in
  each of the three categories, and zero accepted candidates wrong on hidden vectors.
- **Kill:** if no model passes, stop before building an envelope. Byte authoring is the
  premise; nothing above it is worth tooling if the premise fails.

## Gate 2: can an existing executable survive sequential change?

- **Tasks:** 10 independently frozen programs, each receiving 10 sequential edits (100
  valid transactions), split evenly across literal, predicate, loop-state,
  output-policy, and boundary changes. Plus 20 invalid transactions: stale
  `base_digest`, capacity overflow, invalid branch target, mismatched layout map, and
  simulated interrupted publication.
- **Rules:** no whole-image regeneration. If an edit fails and blocks the rest of its
  chain, every blocked descendant counts as a failure.
- **Pass:** at least 95 of 100 valid edits accepted within budget; 20 of 20 invalid
  transactions rejected with the prior revision still runnable; zero changed bytes
  outside declared spans; 100% of accepted revisions pass hidden regressions and
  rollback exactly.
- **Kill:** if sequential edits decay, or any invalid transaction corrupts state, halt
  and fix the contract before measuring anything else.

## Gate 3: does it win outside the demo?

- **Tasks:** 30 new paired maintenance requests across record filters, counters, and
  validators.
- **Baselines (both required):**
  1. A model editing C, with warm incremental native builds and identical behavioral
     tests.
  2. A conventional fixed-slot C control, which isolates whether a win comes from
     AI-native machine-code editing or merely from packaging a program into a fixed
     slot.
- **Accounting:** compare against the faster correct baseline, use identical deployment
  compression on both sides, and charge verification equally.
- **Pass:** at least 29 of 30 accepted, no fewer successes than the baseline, zero
  hidden wrong answers, and a median end-to-end accepted change at least 1.5× faster
  than the faster correct baseline, with a paired 95% bootstrap lower bound strictly
  above parity. Startup latency, peak RSS, and steady-state throughput within 1.1× of
  the baseline or better.
- **Honest interpretation:** if only the compressed delta is smaller and end-to-end
  speed is not, the delta result is reported on its own and the speed bet is not
  claimed. If the fixed-slot C control matches the win, the result is evidence for a
  packaging technique, not for an AI-only development system.

## Gate 4: complete programs from spec alone

- **Tasks:** 12 unseen complete programs of roughly 1 to 4 KB executable size: 3
  record or text CLI filters, 3 integer or delimiter parsers, 3 hash or checksum
  utilities, and 3 record sorters or aggregators. Each is decomposed into verified
  ranges of at most 128 model-authored bytes that call directly embedded catalog
  routines. Three fresh
  sessions each: 36 runs.
- **Baseline:** the same specification authored as C and compiled with
  `clang -O3 -march=<cpu> -static` (musl), on identical hidden suites, in randomized
  paired order.
- **Pass:**
  - correctness: at least 30 of 36 runs accepted, at least 10 of 12 distinct programs
    passing in at least 2 of 3 sessions, and zero accepted wrong answers;
  - attempts: median accepted program needs at most 2 repair turns per range, with the
    hard cap of 3 attempts per range and no fallback to generated C or assembly;
  - size: median executable at least 3× smaller than the `clang -O3 -static` build
    (paired 95% bootstrap lower bound at least 2× smaller), inside the 1 to 4 KB
    envelope;
  - tokens: median total tokens, including retries and failures, at most 5× the C
    baseline;
  - runtime: cold startup and steady-state throughput within 1.1× of the baseline or
    better.
- **Kill:** below 30 of 36 accepted, any accepted binary failing a hidden test, or
  tokens above the 5× ceiling means greenfield composition through the catalog is not
  claimed.

## Per-program proof cards

Every accepted program and every catalog routine publishes a proof card comparing it
against the faster of `clang -O3 -march=<cpu> -static` (musl) and
`rustc -C opt-level=3 -C target-cpu=<cpu>` built from the same intent and tests.
Matching `-march` and `target-cpu` is mandatory: a target-specific optimization never
claims a win against generic compiler output.

Measured on the same isolated hardware, in randomized paired order, at least 5
independent runs, cold and warm separated, reporting medians and 95% bootstrap
confidence intervals:

1. correctness: 100% agreement with the baseline on hidden differential vectors;
2. artifact size and compressed update delta;
3. cold startup latency, process spawn to exit on minimal input;
4. steady-state throughput on large stress inputs;
5. peak RSS, and end-to-end accepted-edit turnaround.

A win is claimed only on axes whose 95% bootstrap lower bound clears parity. Matching
`-O3` scalar throughput while winning size, startup, or edit turnaround is reported as
exactly that, never as beating `-O3` compute speed.
