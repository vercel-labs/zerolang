# Proving routines (`--experimental=prove`)

Enable via `--experimental=prove` or `ZERO_EXPERIMENTAL=prove` (`=` required). Experimental commands may change or be removed without a major release.

```sh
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

- Parallelism, determinism, and caching: `--jobs <1..32>`, `--rlimit <1..100000000>`, external cache (default `~/.cache/zerolang/prove`) with `--no-cache`, `--cache-dir`, `--cache-max-mb`, `--clear-cache`. Receipts use `zerolang-proof-receipt-v2` (`cache`, unweakened `counterexample` on `REFUTED`, `solved_queries`, `solved_query_set_sha256`, `doitm_list_revision` `2024-03` under `x86_64-doitm-v1`).
- Targets: `prove` and `spec-*` accept `--target wasm32`, `wasm64`, `wasm32-threads`, or `wasm64-threads` (not `wasm*-core`/`wasi`/`browser`). Side-channel `--ct-model` values: `x86_64-doitm-v1`, `aarch64-dit-v1`, `wasm32-ct-v1`, `wasm32-ct-strict-v1`, `wasm64-ct-v1`, `wasm64-ct-strict-v1`, `wasm32-threads-ct-v1`, `wasm64-threads-ct-v1` (wasm receipts record `host_jit_erasure_unverified: true`).
- `zerolang-spec-v1`: `params` entries require `"kind": "int" | "ptr"`; unsigned sorts (`u8`, `u32`, `u64`); parameter refs use `"op": "param"` (not `"var"`); arithmetic uses `"add"`/`"sub"`/`"mul"`; memory framing uses `{"op":"mem_unchanged_all"}` or `frame_outside`:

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
