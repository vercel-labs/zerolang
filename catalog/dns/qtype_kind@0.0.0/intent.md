# dns/qtype_kind@0.0.0

## x86_64

Classify common RFC 1035 / IANA DNS QTYPE/TYPE record codes (`0..65535`):
- `1`: A (`1`)
- `2`: NS (`2`)
- `3`: CNAME (`5`)
- `4`: SOA (`6`)
- `5`: PTR (`12`)
- `6`: MX (`15`)
- `7`: TXT (`16`)
- `8`: AAAA (`28`)
- `9`: SRV (`33`)
- `10`: ANY (`255`)
- `0`: other

- ABI: `rdi = qtype` (`0..65535`) -> `rax = kind` (`0..10`).

## arm64

Classify common DNS QTYPE codes -> `0..10`.

- ABI: `x0 = qtype` (`0..65535`) -> `x0 = kind` (`0..10`).

## wasm32

Classify common DNS QTYPE codes -> `0..10`.
