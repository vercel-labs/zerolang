# MCP server (`zero mcp`)

`zero mcp` serves 11 read-only CLI tools over stdio using newline-delimited JSON-RPC 2.0 (takes no CLI arguments, relative paths resolve against startup directory):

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
| `zero_prove` | none (`hex`+`spec`, `wasm`+`func`+`spec`, or `dir`) | `target`, `hex`, `wasm`, `func`, `offset`, `length`, `spec`, `contract`, `hints`, `dir`, `arch`, `routine`, `profile`, `mode`, `ct_model`, `solver`, `crosscheck_solver`, `timeout_ms`, `rlimit`, `jobs`, `no_cache`, `cache_max_mb`, `no_persistent_z3`, `smt_only`, `fragment_exit` |
| `zero_test` | `project` | `range` |
| `zero_lint` | `file` | `base`, `target`, `scope` |
| `zero_offset_propose` | `at`, `expected`, `new` (plus `project`+`range` or `file`) | `project`, `range`, `file`, `target` |
| `zero_hex_index_search` | `file` (plus at least one filter) | `target`, `base`, `query`, `label`, `mnemonic`, `bytes`, `reg`, `syscall`, `calls`, `called_by`, `comment`, `limit`, `context` |
| `zero_hex_index_slice` | `file` (plus one selector) | `target`, `base`, `routine`, `label`, `lines`, `range`, `context`, `with_disasm`, `raw` |
| `zero_coverage_report` | `project`, `counters` | `range`, `source`, `scope`, `exclusions`, `exclusions_policy`, `require_sealed`, `gate_require_passing_tests`, `allow_script_counters`, `min`, `min_insns`, `min_branches`, `min_routines`, `min_lines`, `max_excluded` |
| `zero_coverage_show` | `project`, `counters` | `range`, `source`, `scope`, `exclusions`, `exclusions_policy`, `only_uncovered`, `context`, `require_sealed`, `gate_require_passing_tests`, `allow_script_counters` |
| `zero_catalog_search` | none | `q`, `target`, `profile`, `domain`, `limit`, `catalog_dir` |
| `zero_catalog_show` | `id` | `target`, `hex`, `catalog_dir` |

- Schemas use snake_case names with `additionalProperties: false`. `base`, `at`, `offset`, `length` are strings (decimal or `0x` hex); `fragment_exit` is `string[]`; `lines` is `"<n>"` or `"<start>..<end>"`; `range` is byte offsets on `zero_hex_index_slice` and a project range id on `zero_verify`, `zero_test`, `zero_offset_propose`; `scope` is a routine/label, `"lines:<a..b>"`, `"L<a>..L<b>"`, or `"<a..b>"`.
- Envelope: `structuredContent` holds `exitCode`, plus `report` (parsed JSON when untruncated) or `stdout` (raw slice or truncated text), and optional `stderr`, `signal`, `timedOut`, `truncated`. `isError` is `true` when `exitCode !== 0`.
- Limits: 4 MiB incoming line cap, 1 MiB per-stream stdout/stderr cap, max 4 concurrent calls, 5-minute timeout.
- Exclusions: `zero_test` omits `--scripts`, `--dir`, `--timeout-ms` (`tests/public.json` only); `zero_prove` omits `--emit-smt2`, `--clear-cache`, `--cache-dir` and resolves solvers outside the workspace; `zero_catalog_show` omits `--out`; mutating commands (`new`, `create`, `edit`, `write`, `rollback`, `pack`, `catalog place`, `fmt`) stay CLI-only.
