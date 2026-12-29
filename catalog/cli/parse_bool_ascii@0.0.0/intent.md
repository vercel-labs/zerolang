# cli/parse_bool_ascii@0.0.0

## x86_64

Parse an ASCII CLI boolean token `[arg, arg + len)` case-insensitively: returns `1` for `"1"`, `"true"`, `"yes"`, `"on"`; `0` for `"0"`, `"false"`, `"no"`, `"off"`; and `-1` for any other input.

- ABI: `rdi = arg` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax`: `1` (true), `0` (false), or `-1` (invalid).
- Edge cases: `"1"`/`"true"`/`"TRUE"`/`"Yes"`/`"oN"` -> `1`; `"0"`/`"false"`/`"FALSE"`/`"No"`/`"OFF"` -> `0`; `""`, `"2"`, `"t"`, `"true "`, `"falsee"`, `"\x10"`, `"\xf4rue"` -> `-1`.

## arm64

Parse an ASCII CLI boolean token `[arg, arg + len)` case-insensitively: returns `1` for `"1"`, `"true"`, `"yes"`, `"on"`; `0` for `"0"`, `"false"`, `"no"`, `"off"`; and `-1` for any other input.

- ABI: `x0 = arg` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0`: `1` (true), `0` (false), or `-1` (invalid).
- Edge cases: `"1"`/`"true"`/`"TRUE"`/`"Yes"`/`"oN"` -> `1`; `"0"`/`"false"`/`"FALSE"`/`"No"`/`"OFF"` -> `0`; `""`, `"2"`, `"t"`, `"true "`, `"falsee"`, `"\x10"`, `"\xf4rue"` -> `-1`.
