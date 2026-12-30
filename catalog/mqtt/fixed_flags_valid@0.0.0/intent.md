# mqtt/fixed_flags_valid@0.0.0

## x86_64

Return `1` if fixed-header byte `b0` has legal OASIS MQTT v5.0 §2.1.3 / §3.3.1 flags for its packet type (`PUBLISH`: QoS!=3 and DUP==0 when QoS==0; `PUBREL`/`SUBSCRIBE`/`UNSUBSCRIBE`: flags==`0x02`; all other defined types: flags==`0x00`; type `0`: invalid), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: CONNECT `0x10`->`1`, `0x11`->`0`; SUBSCRIBE `0x82`->`1`, `0x80`->`0`; PUBLISH QoS0+DUP `0x38`->`0`, QoS1+DUP `0x3a`->`1`, QoS3 `0x36`->`0`.

## arm64

Return `1` if fixed-header byte `b0` has legal OASIS MQTT v5.0 §2.1.3 / §3.3.1 flags for its packet type (`PUBLISH`: QoS!=3 and DUP==0 when QoS==0; `PUBREL`/`SUBSCRIBE`/`UNSUBSCRIBE`: flags==`0x02`; all other defined types: flags==`0x00`; type `0`: invalid), else `0`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: CONNECT `0x10`->`1`, `0x11`->`0`; SUBSCRIBE `0x82`->`1`, `0x80`->`0`; PUBLISH QoS0+DUP `0x38`->`0`, QoS1+DUP `0x3a`->`1`, QoS3 `0x36`->`0`.

## wasm32

Validate MQTT v5.0 §2.1.3 fixed-header flags for byte `b0`.

- ABI: `(b0: i32) -> valid: i32`.
