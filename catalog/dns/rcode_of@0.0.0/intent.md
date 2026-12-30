# dns/rcode_of@0.0.0

## x86_64

Extract the 4-bit RFC 1035 §4.1.1 RCODE field (`flags & 15`, `0..15`: `0`=NOERROR, `1`=FORMERR, `2`=SERVFAIL, `3`=NXDOMAIN, `4`=NOTIMP, `5`=REFUSED) from the 16-bit DNS header flags word `flags` (`0..65535`).

- ABI: `rdi = flags` (`0..65535`) -> `rax = rcode` (`0..15`).

## arm64

Extract `flags & 15`.

- ABI: `x0 = flags` (`0..65535`) -> `x0 = rcode` (`0..15`).

## wasm32

Extract `flags & 15`.
