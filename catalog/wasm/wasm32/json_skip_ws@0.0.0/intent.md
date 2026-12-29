# wasm/json_skip_ws

Skip leading RFC 8259 JSON whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`) in `[buf, buf + len)` and return the 0-based byte offset of the first non-whitespace byte, or `len` if all bytes are whitespace. Pure `wasm32-core` parity for `json/skip_ws`.
