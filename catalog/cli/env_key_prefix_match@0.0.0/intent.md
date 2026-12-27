# cli/env_key_prefix_match@0.0.0

Return `1` if environment entry prefix `entry[0..len)` exactly matches a valid POSIX `"KEY="` lookup probe `key_eq[0..len)` (`len >= 2`, `key_eq[len-1] == '='`, `key_eq[0..len-1)` matching `^[A-Za-z_][A-Za-z0-9_]*$`); else `0`.

- ABI: `rdi = entry`, `rsi = key_eq` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = matched` (`0 | 1`).
- Edge cases: `("PATH=", "PATH=")` -> `1`; `("_A9=", "_A9=")` -> `1`; `("PATH2", "PATH=")` -> `0`; `("PAT=x", "PATH=")` -> `0`; `("0A=", "0A=")` -> `0`; `("A=B=", "A=B=")` -> `0`; `("=", "=")` -> `0`.
