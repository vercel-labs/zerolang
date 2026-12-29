# tcp/port_class@0.0.0

## x86_64

Classify an IANA RFC 6335 §6 16-bit TCP/UDP port number: `0`=reserved (`0`), `1`=system/well-known (`1..1023`), `2`=user/registered (`1024..49151`), `3`=dynamic/ephemeral (`49152..65535`).

- ABI: `rdi = port` (`0..65535`) -> `rax = cls` (`0..3`).
- Edge cases: `0`->`0`; `1`, `443`, `1023` -> `1`; `1024`, `8080`, `49151` -> `2`; `49152`, `65535` -> `3`.

## arm64

Classify an IANA RFC 6335 §6 16-bit TCP/UDP port number: `0`=reserved (`0`), `1`=system/well-known (`1..1023`), `2`=user/registered (`1024..49151`), `3`=dynamic/ephemeral (`49152..65535`).

- ABI: `x0 = port` (`0..65535`) -> `x0 = cls` (`0..3`).
- Edge cases: `0`->`0`; `1`, `443`, `1023` -> `1`; `1024`, `8080`, `49151` -> `2`; `49152`, `65535` -> `3`.
