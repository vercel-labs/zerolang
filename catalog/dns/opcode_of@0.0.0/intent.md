# dns/opcode_of@0.0.0

## x86_64

Extract the 4-bit RFC 1035 §4.1.1 OPCODE field (`(flags >> 11) & 15`, `0..15`: `0`=Query, `1`=IQuery, `2`=Status, `4`=Notify, `5`=Update) from the 16-bit DNS header flags word `flags` (`0..65535`).

- ABI: `rdi = flags` (`0..65535`) -> `rax = opcode` (`0..15`).

## arm64

Extract `(flags >> 11) & 15`.

- ABI: `x0 = flags` (`0..65535`) -> `x0 = opcode` (`0..15`).

## wasm32

Extract `(flags >> 11) & 15`.
