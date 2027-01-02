# Proving routines (`zero prove`)

Proof commands are on the main CLI (`prove`, `prove-all`, `spec-check`, `spec-fmt`, `spec-parse`, `spec-eval`, `scaffold`, `verify-receipt`, `coverage --with-proofs`, `lsp --with-proofs`). Default `zero lsp` stays buffer-only without `--with-proofs`. `--experimental=prove` is accepted as a deprecated no-op for one release, and `--smt-only` is deprecated (produces unsealed receipts).

```sh
zero spec-check --spec spec.json --contract contract.json
zero spec-fmt --spec spec.json --contract contract.json [--compact]
zero spec-parse --input compact.spec.json --contract contract.json
zero spec-eval --spec spec.json --cases cases.json --contract contract.json
zero scaffold --hex leaf.hex --spec spec.json --contract contract.json
zero prove --hex leaf.hex --spec spec.json --contract contract.json --solver auto
zero prove-all --dir catalog/core --jobs 4 --format ndjson --solver auto
zero verify-receipt --receipt receipt.json --hex leaf.hex --spec spec.json --contract contract.json
zero lsp --with-proofs --target linux-x86_64
zero prove --hex avx512.hex --profile zerolang-avx512-v1 --spec spec.json --contract contract.json --mode full --ct-model x86_64-doitm-v1
zero prove --target linux-aarch64 --hex leaf_a64.hex --profile zerolang-neon-arm64-v1 --spec spec.json --contract contract.json --mode full --ct-model aarch64-dit-v1
zero spec-check --spec add.spec.json --target wasm32
zero prove --target wasm32 --wasm add.wasm --func add --spec add.spec.json --solver auto
zero prove --target wasm32 --wasm ct.wasm --func ct_memeq --spec spec.json --mode full --ct-model wasm32-ct-v1 --solver auto
zero spec-check --spec add64.spec.json --target wasm64
zero prove --target wasm64 --wasm add64.wasm --func add --spec add64.spec.json --solver auto
zero prove --target wasm64 --wasm ct64.wasm --func ct_leaf --spec spec64.json --mode full --ct-model wasm64-ct-v1 --solver auto
# WebAssembly Threads: default single-thread-atomics (unshared) or opt-in interference-havoc (shared trap-safety)
zero prove --target wasm32-threads --wasm atomic_unshared.wasm --func f --spec spec.json --blocking-context main --solver auto
zero prove --target wasm32-threads --wasm atomic_shared.wasm --func f --spec trap_spec.json --concurrency-model interference-havoc --blocking-context worker --solver auto
zero prove --target wasm64-threads --wasm atomic64_unshared.wasm --func f --spec spec64.json --mode full --ct-model wasm64-threads-ct-v1 --solver auto
```

- Parallelism, determinism, and caching: `--jobs <1..32>`, `--rlimit <1..100000000>`, external cache (default `~/.cache/zerolang/prove`) with `--no-cache`, `--cache-dir`, `--cache-max-mb`, `--clear-cache`. Receipts use `zerolang-proof-receipt-v2` (`cache`, unweakened `counterexample` on `REFUTED`, `solved_queries`, `solved_query_set_sha256`, `doitm_list_revision` `2024-03` under `x86_64-doitm-v1`).
- Native FP, standalone rodata, and stack arguments: `--fp-model refuse` stays the fail-closed default on native targets (pass `--fp-model ieee` or use float specs for x86-64 SSE/AVX/FMA3/EVEX FP and AArch64 scalar/NEON FP including NEON `cmode=15` `fmov #imm`). Standalone native PC-relative rodata loads (`adr`/`adrp`, RIP-relative) accept `--rodata-hex`, `--rodata-va`, and `--code-va`. Hint `reg_bindings`/`ret_bindings` accept XMM/V float registers and `stack_u32`/`stack_u64`/`stack_f32`/`stack_f64` slots; unpinned scalar args past SysV (6 GPR / 8 XMM) or AAPCS64 (8 GPR / 8 FP) registers fall back to standard positional 8-byte stack slots (`[rsp+8]`, `[sp+0]`).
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
