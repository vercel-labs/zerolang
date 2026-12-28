# wasmhdr-arm64/limits_has_max@0.0.0

Detect whether a WebAssembly limits flags byte encodes a maximum bound.

Returns `1` iff WebAssembly §5.3.4 limits flag byte `flags` is `0x01` (min+max) or `0x03` (shared min+max), else `0`.
