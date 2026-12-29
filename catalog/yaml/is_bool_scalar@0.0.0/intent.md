# yaml/is_bool_scalar@0.0.0

## x86_64

Parse a YAML 1.2 Core Schema §10.2.1.2 boolean scalar `[val, val + len)`: return `1` for `"true"`/`"True"`/`"TRUE"`, `0` for `"false"`/`"False"`/`"FALSE"`, or `-1` otherwise.

- ABI: `rdi = val` (readable, span `rsi`), `rsi = len` -> `rax = bool_val` (`-1 | 0 | 1`).
- Edge cases: `"true"`, `"True"`, `"TRUE"` -> `1`; `"false"`, `"False"`, `"FALSE"` -> `0`; `"yes"`, `"no"`, `"tRuE"`, `"FALSe"`, `""` -> `-1`.

## arm64

Parse a YAML 1.2 Core Schema §10.2.1.2 boolean scalar `[val, val + len)`: return `1` for `"true"`/`"True"`/`"TRUE"`, `0` for `"false"`/`"False"`/`"FALSE"`, or `-1` otherwise.

- ABI: `x0 = val` (readable, span `x1`), `x1 = len` -> `x0 = bool_val` (`-1 | 0 | 1`).
- Edge cases: `"true"`, `"True"`, `"TRUE"` -> `1`; `"false"`, `"False"`, `"FALSE"` -> `0`; `"yes"`, `"no"`, `"tRuE"`, `"FALSe"`, `""` -> `-1`.
