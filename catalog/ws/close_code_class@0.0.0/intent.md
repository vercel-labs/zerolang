# ws/close_code_class@0.0.0

## x86_64

Classify an RFC 6455 §7.4 WebSocket close status code `code` (`0..65535`):
- `1`: protocol defined (`1000..1015`)
- `2`: reserved / IANA (`1016..2999`)
- `3`: library / framework (`3000..3999`)
- `4`: private / application (`4000..4999`)
- `0`: invalid (`< 1000` or `>= 5000`)

- ABI: `rdi = code` (`0..65535`) -> `rax = cls` (`0..4`).

## arm64

Classify an RFC 6455 §7.4 WebSocket close status code -> `0..4`.

- ABI: `x0 = code` (`0..65535`) -> `x0 = cls` (`0..4`).

## wasm32

Classify an RFC 6455 §7.4 WebSocket close status code -> `0..4`.
