# Testing, execution, fuzzing, and coverage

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
zero test --scripts --dir examples/yes   # zerolang-manifest-v2 suites
zero test --wasm worker.wasm --threads 1,2,3,4 --mem-dump 0:64  # determinism across thread counts (not race freedom)
```

## Execution, tracing, and profiling

```sh
# Verified leaf execution and tracing (space-separated flags only)
zero run-leaf [--target linux-aarch64] [--profile <id>] --code-hex "<mem-order-hex>" --stdin-hex 616263
zero trace-leaf [--target linux-aarch64] [--profile <id>] --code-hex "<mem-order-hex>" --stdin-hex 6162 --predict pred.json

# Whole-program ELF execution (--project verifies image first; --unverified runs without a project; never pass both)
zero run-elf --elf prog.elf --project demo --stdin-hex 616263 [--source prog.hex] [--fixture-dir dir] [--output-dir out]
zero run-elf --unverified --elf hand-written.elf --stdin-hex 616263

# WebAssembly trace & native/wasm profile
zero trace --wasm add64.wasm --invoke add --arg i64:2 --arg i64:40 [--max-memory <bytes>]
zero trace --wasm atomic.wasm --workers 2 --invoke worker --schedule random --schedule-seed 1 --detect-races
zero profile --file prog.hex --perf-input samples.txt --load-va 0x555555554000 --top 10
zero profile --wasm add.wasm --invoke add --arg i32:2 --arg i32:40
```

- Hardware breakpoints/watchpoints (up to 4): `--break-offset <off>`, `--watch-addr <addr:len:r|w|rw>`.
- Large zero-filled `.bss` segments (> 1 MiB): pass opt-in `--max-bss-bytes <n>` (`1048576`..`268435456`, matching `verify`/`verify-elf`) to `run-elf`, `test`, `fuzz`, or `coverage`.
- On `linux-aarch64`, `run-leaf`, `trace-leaf`, `run-elf` (`ET_EXEC` and static PIE `ET_DYN`), and `fuzz` run on the built-in emulator when `guest-exec` is absent.
- Shared-memory wasm `zero trace` flags: `--workers <n>`, `--thread-plan <path>`, `--schedule round-robin|random`, `--schedule-seed <n>`, `--quantum <n>`, `--ns-per-step <n>`, `--detect-races`, `--abort-on-trap`, `--main-thread-no-wait`.

## Fuzzing

```sh
zero fuzz --project demo --iterations 200 --seed 1 [--coverage --coverage-dir cov]
zero fuzz --elf prog.elf --source prog.hex --iterations 200 --seed 1 [--fuzz-argv] [--fuzz-file input.bin]
zero fuzz --wasm add.wasm --invoke add --iterations 200 --seed 1
```

## Coverage (experimental)

`zero coverage` and `--coverage` on `test` / `fuzz` are experimental and may change without a major release.

```sh
zero test --project demo --coverage --coverage-dir cov
zero coverage merge --project demo --counters cov --require-sealed -o merged.covraw.json
zero coverage report --project demo --counters cov --format summary
zero coverage show --project demo --counters cov --only-uncovered
zero coverage export --project demo --counters cov --format lcov --listing-dir listings -o tested.info
```

- Fails closed on `--unverified`, stale `tests_digest` (`cov-stale-tests`), modified code (`cov-code-modified`), conflicting merge lineage (`cov-merge-conflict`), and unwired targets (`cov-backend-unavailable`).
- `--gate-require-passing-tests` counts only passing `test_hits` (excludes oracle-free `fuzz_hits`).
- For `--experimental=prove`, see [prove.md](prove.md). For `zero mcp`, see [mcp.md](mcp.md).
