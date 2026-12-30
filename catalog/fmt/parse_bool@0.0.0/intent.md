# fmt/parse_bool@0.0.0

## x86_64

Parse an ASCII boolean literal using strict standard rules: `"1"`, `"t"`, `"T"`, `"true"`, `"TRUE"`, `"True"` -> `1`; `"0"`, `"f"`, `"F"`, `"false"`, `"FALSE"`, `"False"` -> `0`; any other input -> `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1 | 0 | 1`).
- Edge cases: `"true"`, `"True"`, `"TRUE"`, `"1"`, `"t"`, `"T"` -> `1`; `"false"`, `"False"`, `"FALSE"`, `"0"`, `"f"`, `"F"` -> `0`; `""`, `"yes"`, `"trUe"`, `"true "` -> `-1`.

## arm64

Parse an ASCII boolean literal using strict standard rules: `"1"`, `"t"`, `"T"`, `"true"`, `"TRUE"`, `"True"` -> `1`; `"0"`, `"f"`, `"F"`, `"false"`, `"FALSE"`, `"False"` -> `0`; any other input -> `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1 | 0 | 1`).
- Edge cases: `"true"`, `"True"`, `"TRUE"`, `"1"`, `"t"`, `"T"` -> `1`; `"false"`, `"False"`, `"FALSE"`, `"0"`, `"f"`, `"F"` -> `0`; `""`, `"yes"`, `"trUe"`, `"true "` -> `-1`.

## wasm32

Parse an ASCII boolean literal using strict standard rules: `"1"`, `"t"`, `"T"`, `"true"`, `"TRUE"`, `"True"` -> `1`; `"0"`, `"f"`, `"F"`, `"false"`, `"FALSE"`, `"False"` -> `0`; any other input -> `-1`.

- ABI: `(buf: i32, len: i32) -> val: i32` (`-1 | 0 | 1`).
- Edge cases: `"true"`, `"True"`, `"TRUE"`, `"1"`, `"t"`, `"T"` -> `1`; `"false"`, `"False"`, `"FALSE"`, `"0"`, `"f"`, `"F"` -> `0`; `""`, `"yes"`, `"trUe"`, `"true "` -> `-1`.
