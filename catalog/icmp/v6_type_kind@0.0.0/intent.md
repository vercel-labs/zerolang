# icmp/v6_type_kind@0.0.0

## x86_64

Classify RFC 4443/4861 ICMPv6 message type `t`: `1`=DestUnreach(`1`), `2`=PacketTooBig(`2`), `3`=TimeExceeded(`3`), `4`=ParamProb(`4`), `5`=EchoReq(`128`), `6`=EchoReply(`129`), `7`=NDP(`133..137`), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = kind` (`0..7`).

## arm64

- ABI: `x0 = t` -> `x0 = kind`.

## wasm32

- ABI: `(t: i32) -> kind: i32`.
