# resp/type_of@0.0.0

## x86_64

Classify a Redis RESP2/RESP3 leading prefix byte `b` (`0..255`): `0`=invalid, `1`=`'+'` simple string, `2`=`'-'` error, `3`=`':'` integer, `4`=`'$'` bulk string, `5`=`'*'` array, `6`=`'_'` null, `7`=`'#'` boolean, `8`=`','` double, `9`=`'%'` map, `10`=`'~'` set.

- ABI: `rdi = b` (`0..255`) -> `rax = kind` (`0..10`).
- Edge cases: all 10 prefix bytes return `1..10`; ASCII letters, digits, and high bytes return `0`.

## arm64

Classify a Redis RESP2/RESP3 leading prefix byte `b` (`0..255`): `0`=invalid, `1`=`'+'` simple string, `2`=`'-'` error, `3`=`':'` integer, `4`=`'$'` bulk string, `5`=`'*'` array, `6`=`'_'` null, `7`=`'#'` boolean, `8`=`','` double, `9`=`'%'` map, `10`=`'~'` set.

- ABI: `x0 = b` (`0..255`) -> `x0 = kind` (`0..10`).
- Edge cases: all 10 prefix bytes return `1..10`; ASCII letters, digits, and high bytes return `0`.
