# wasmhdr-arm64/export_kind_valid@0.0.0

Validate WebAssembly export/import descriptor kind byte.

Returns `1` iff descriptor kind `k` is in `0..3` (WebAssembly §5.5.10: `0`=func, `1`=table, `2`=mem, `3`=global), else `0`.
