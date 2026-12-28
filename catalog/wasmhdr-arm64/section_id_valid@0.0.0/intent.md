# wasmhdr-arm64/section_id_valid@0.0.0

Validate WebAssembly 2.0 standard section ID byte.

Returns `1` iff section ID `id` is in `0..12` (WebAssembly 2.0 §5.5.2 Custom through DataCount sections), else `0`.
