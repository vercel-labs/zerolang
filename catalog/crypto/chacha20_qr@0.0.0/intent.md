# crypto/chacha20_qr@0.0.0

## x86_64

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)`.

- Signature: `(rdi = state) -> rax = 0`
- Constant-time model: `x86_64-doitm-v1` (erases secret registers `rcx`, `rdx`, `r8` and all status flags before `ret`).

## arm64

## Behavior

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)` (`x0`), erasing secret scratch registers and flags before returning `0` in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = state` (readwrite 16 B) -> `x0 = 0`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 108 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `crypto/chacha20_qr@0.0.0`.

## wasm32

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)`, returning `0` on success or `-1` if `state > 65520`.

- Export: `chacha20_qr` with signature `(i32 state) -> i32 ok` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `state <= 65520` (16-byte span within the 65536-byte linear memory page). If `state > 65520`, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `crypto/chacha20_qr@0.0.0`.
