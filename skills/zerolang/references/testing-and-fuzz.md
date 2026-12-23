# Testing, execution, fuzzing, and experimental commands

## Project and script tests

`tests/public.json` schema (`stdout` is `<decimal>\n` for leaf projects):

```json
{
  "cases": [
    { "name": "empty", "stdin_hex": "", "stdout": "0\n", "exit": 0 },
    { "name": "abc", "stdin_hex": "616263", "stdout": "294\n", "exit": 0 }
  ]
}
```

```sh
zero test --project demo
zero test --scripts --dir examples/yes   # zerolang-manifest-v2 suites (needs no exposed evaluator key)
zero test --wasm worker.wasm --threads 1,2,3,4 --mem-dump 0:64  # checks determinism across thread counts, not race freedom
```

## Execution, tracing, and profiling

```sh
# Verified leaf execution and register tracing (space-separated flags only)
zero run-leaf [--target linux-aarch64] [--profile <id>] --code-hex "<mem-order-hex>" --stdin-hex 616263
zero trace-leaf [--target linux-aarch64] [--profile <id>] --code-hex "<mem-order-hex>" --stdin-hex 6162 --predict pred.json

# Whole-program ELF execution (--fixture-dir read-only at /fixture, --output-dir read-write at /output)
zero run-elf --elf prog.elf --project demo --stdin-hex 616263 --source prog.hex [--fixture-dir dir] [--output-dir out]

# The image is verified against the project --project names, by the verifier verify-elf runs.
# No project means no run. --unverified runs an image with no project, for lab work, and the
# report says verified: false. The two flags together are a usage error.
zero run-elf --elf prog.elf --project demo --stdin-hex 616263
zero run-elf --unverified --elf hand-written.elf --stdin-hex 616263

# Tracing and profiling (native perf script or built-in wasm32/wasm64/threads interpreter)
zero trace --wasm add64.wasm --invoke add --arg i64:2 --arg i64:40 [--max-memory <bytes>]
zero trace --wasm atomic.wasm --workers 2 --invoke worker --schedule random --schedule-seed 1 --detect-races
zero profile --file prog.hex --perf-input samples.txt --load-va 0x555555554000 --top 10
zero profile --wasm add.wasm --invoke add --arg i32:2 --arg i32:40
```

- Hardware breakpoints and watchpoints (up to 4 slots): `--break-offset <off>` and
  `--watch-addr <addr:len:r|w|rw>`.
- On `linux-aarch64`, `run-leaf`, `trace-leaf`, `run-elf` (`ET_EXEC` and static PIE `ET_DYN`), and
  `fuzz` run automatically on the built-in AArch64 emulator when `guest-exec` is absent.
- On shared-memory WebAssembly modules, `zero trace` accepts `--workers <n>` or `--thread-plan <path>`,
  `--schedule round-robin|random`, `--schedule-seed <n>`, `--quantum <n>`, `--ns-per-step <n>`,
  `--detect-races`, `--abort-on-trap`, and `--main-thread-no-wait`.

## Fuzzing

```sh
zero fuzz --project demo --iterations 200 --seed 1 [--coverage --coverage-dir cov]
zero fuzz --elf prog.elf --source prog.hex --iterations 200 --seed 1 [--fuzz-argv] [--fuzz-file input.bin]
zero fuzz --wasm add.wasm --invoke add --iterations 200 --seed 1
```

## Coverage (experimental)

`zero coverage` and `--coverage` on `zero test` and `zero fuzz` are experimental and may change
without a major release.

```sh
# Collect sealed counters inside the judging engine (AArch64 emulator or Linux x86-64 guest-exec leaves)
zero test --project demo --coverage --coverage-dir cov
zero coverage merge --project demo --counters cov --require-sealed -o merged.covraw.json
zero coverage report --project demo --counters cov --format summary
zero coverage show --project demo --counters cov --only-uncovered
zero coverage export --project demo --counters cov --format lcov --listing-dir listings -o tested.info
```

- `zero coverage` fails closed on `--unverified`, on stale `tests_digest` (`cov-stale-tests`), on
  executable-page tampering (`cov-code-modified`), on conflicting merge lineage
  (`cov-merge-conflict`), and on unwired targets (`cov-backend-unavailable`).
- `--gate-require-passing-tests` counts only passing `test_hits` and excludes oracle-free `fuzz_hits`.

## Experimental commands (opt-in)

Enable via `--experimental=<name>` or `ZERO_EXPERIMENTAL=<name>` (`=` required). Experimental
commands may change or be removed without a major release.

```sh
# hex-index: read-only index, search, slice, and --scope check output (x86-64, AArch64, wasm32, wasm64, wasm*-threads)
zero --experimental=hex-index index --file prog.hex [--target <id>]
zero --experimental=hex-index search --file prog.hex --mnemonic call
zero --experimental=hex-index slice --file prog.hex --routine main
zero --experimental=hex-index lint --file prog.hex --scope main

# prove: zerolang-spec-v1 check/fmt/eval and SMT functional, trap-safety, or side-channel proofs
zero --experimental=prove spec-check --spec spec.json --contract contract.json
zero --experimental=prove spec-eval --spec spec.json --cases cases.json --contract contract.json
zero --experimental=prove prove --hex leaf.hex --spec spec.json --contract contract.json --solver auto
zero --experimental=prove prove --elf path/to/binary --symbol fn_name --spec spec.json --hints fn.proof.json --smt-only --solver z3
zero --experimental=prove prove --hex avx512.hex --profile zerolang-avx512-v1 --spec spec.json --contract contract.json --mode full --ct-model x86_64-doitm-v1
zero --experimental=prove prove --hex linked.hex --offset 0x40 --length 64 --spec caller.spec.json --hints caller.proof.json --callee "-0x40:callee.hex:callee.spec.json:callee.proof.json" --smt-only --solver z3
zero --experimental=prove prove --target linux-aarch64 --hex leaf_a64.hex --profile zerolang-neon-arm64-v1 --spec spec.json --contract contract.json --mode full --ct-model aarch64-dit-v1
zero --experimental=prove prove --target linux-aarch64 --hex loop_a64.hex --spec spec.json --hints loop_a64.proof.json --smt-only --solver z3
zero --experimental=prove spec-check --spec add.spec.json --target wasm32
zero --experimental=prove prove --target wasm32 --wasm add.wasm --func add --spec add.spec.json --solver auto
zero --experimental=prove prove --target wasm32 --wasm ct.wasm --func ct_memeq --spec spec.json --mode full --ct-model wasm32-ct-v1 --solver auto
zero --experimental=prove spec-check --spec add64.spec.json --target wasm64
zero --experimental=prove prove --target wasm64 --wasm add64.wasm --func add --spec add64.spec.json --solver auto
zero --experimental=prove prove --target wasm64 --wasm ct64.wasm --func ct_leaf --spec spec64.json --mode full --ct-model wasm64-ct-v1 --solver auto
# WebAssembly Threads: default single-thread-atomics (unshared) or opt-in interference-havoc (shared trap-safety)
zero --experimental=prove prove --target wasm32-threads --wasm atomic_unshared.wasm --func f --spec spec.json --blocking-context main --solver auto
zero --experimental=prove prove --target wasm32-threads --wasm atomic_shared.wasm --func f --spec trap_spec.json --concurrency-model interference-havoc --blocking-context worker --solver auto
zero --experimental=prove prove --target wasm64-threads --wasm atomic64_unshared.wasm --func f --spec spec64.json --mode full --ct-model wasm64-threads-ct-v1 --solver auto
```

Parallelism, determinism, and caching: `--jobs <1..32>` sets solver queries in flight, `--rlimit <n>`
sets a deterministic per-query solver step limit (`1..100000000`), and solved results are cached
outside the repository (default `~/.cache/zerolang/prove`) with `--no-cache`, `--cache-dir`,
`--cache-max-mb`, and `--clear-cache`. Receipts follow the frozen `zerolang-proof-receipt-v2` schema
(`cache: { enabled, hit, key }`, unweakened `counterexample` on `REFUTED`, retained callee and
entailment records in `solved_queries` and `solved_query_set_sha256`, and `doitm_list_revision`
`2024-03` under `x86_64-doitm-v1`).

Note on targets and specs: `prove` and `spec-*` take `--target wasm32`, `wasm64`, `wasm32-threads`,
or `wasm64-threads` (not `wasm32-core`, `wasm32-wasi`, `wasm32-browser`, `wasm64-core`,
`wasm64-browser`, or `wasm{32,64}-{core,browser}-threads`). For side-channel proofs use `--ct-model`
with `wasm32-ct-v1` / `wasm32-ct-strict-v1`, `wasm64-ct-v1` / `wasm64-ct-strict-v1`,
`wasm32-threads-ct-v1`, or `wasm64-threads-ct-v1` (receipts record
`host_jit_erasure_unverified: true`). Each entry in `params` requires `"kind": "int" | "ptr"`.
Integer sorts in `zerolang-spec-v1` are unsigned (`u8`, `u32`, `u64`, using `u64` for WebAssembly
`i64`), parameter references use `"op": "param"` (not `"var"`, which binds quantifiers), arithmetic
uses `"add"` / `"sub"` / `"mul"`, and memory framing uses `{ "op": "mem_unchanged_all" }` or
`frame_outside`. Minimal `zerolang-spec-v1` example for `add(i64, i64) -> i64`:

```json
{
  "schema": "zerolang-spec-v1",
  "params": [
    { "name": "a", "kind": "int", "sort": "u64" },
    { "name": "b", "kind": "int", "sort": "u64" }
  ],
  "returns": [{ "name": "sum", "sort": "u64" }],
  "requires": [],
  "ensures": [
    { "op": "mem_unchanged_all" },
    {
      "op": "eq",
      "a": { "op": "result", "name": "sum" },
      "b": { "op": "add", "a": { "op": "param", "name": "a" }, "b": { "op": "param", "name": "b" } }
    }
  ]
}
```

## MCP server (`zero mcp`)

`zero mcp` serves seven read-only CLI tools over stdio using newline-delimited JSON-RPC 2.0 (takes
no CLI arguments, relative paths resolve against the server's startup directory):

```json
{
  "mcpServers": {
    "zero": {
      "command": "zero",
      "args": ["mcp"]
    }
  }
}
```

| Tool | Required args | Key optional args |
| --- | --- | --- |
| `zero_verify` | `project` | `source`, `range`, `layout`, `max_bss_bytes`, `cet`, `bti_pac`, `indirect_targets`, `require_guard_gaps`, `memory_subregions`, `memory_subregions_file`, `full` |
| `zero_prove` | none (`hex` + `spec`, `wasm` + `func` + `spec`, or `dir`) | `target`, `hex`, `wasm`, `func`, `offset`, `length`, `spec`, `contract`, `hints`, `dir`, `arch`, `routine`, `profile`, `mode`, `ct_model`, `solver`, `crosscheck_solver`, `timeout_ms`, `rlimit`, `jobs`, `no_cache`, `cache_max_mb`, `no_persistent_z3`, `smt_only`, `fragment_exit` |
| `zero_test` | `project` | `range` |
| `zero_lint` | `file` | `base`, `target`, `scope` |
| `zero_offset_propose` | `at`, `expected`, `new` (plus `project` + `range` or `file`) | `project`, `range`, `file`, `target` |
| `zero_hex_index_search` | `file` (plus at least one filter) | `target`, `base`, `query`, `label`, `mnemonic`, `bytes`, `reg`, `syscall`, `calls`, `called_by`, `comment`, `limit`, `context` |
| `zero_hex_index_slice` | `file` (plus one selector) | `target`, `base`, `routine`, `label`, `lines`, `range`, `context`, `with_disasm`, `raw` |

- Argument formats and types: `base`, `at`, `offset`, and `length` are strings (decimal or `0x`
  hex), `fragment_exit` is `string[]`, `lines` is `"<n>"` or `"<start>..<end>"`, `range` is a byte
  offset `"<start>..<end>"` (decimal or `0x` hex) on `zero_hex_index_slice` and a project range id
  such as `"leaf_main"` on `zero_verify`, `zero_test`, and `zero_offset_propose`, and `scope` is a
  routine/label name, `"lines:<start>..<end>"`, `"L<start>..L<end>"`, or `"<start>..<end>"`.
- Result envelope: `structuredContent` holds `exitCode`, plus `report` (parsed JSON when untruncated)
  or `stdout` (raw slice text or truncated output), and optional `stderr`, `signal`, `timedOut`, and
  `truncated`. `isError` is `true` when `exitCode !== 0`: CLI refusals (exit `1`) place refusal JSON
  in `report`, while pre-spawn argument or concurrency errors return `exitCode: null` with plain text
  in `stderr` and no `report`.
- Limits: 4 MiB incoming line cap, 1 MiB per-stream stdout/stderr cap, at most 4 concurrent calls,
  and a 5-minute per-call timeout.
- Safety exclusions: `zero_test` excludes `--scripts`, `--dir`, and `--timeout-ms` (declarative
  `tests/public.json` only). `zero_prove` excludes `--emit-smt2`, `--clear-cache`, and `--cache-dir`,
  and resolves `z3`/`bitwuzla` only from absolute `PATH` entries outside the workspace. Mutating
  commands (`new`, `create`, `edit`, `write`, `rollback`, `pack`, `catalog place`, `fmt`) stay CLI-only.
