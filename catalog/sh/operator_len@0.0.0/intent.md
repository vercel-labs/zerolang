# sh/operator_len@0.0.0

Return the byte length (`0 | 1 | 2`) of a leading POSIX §2.3 shell control or redirection operator in `[buf, buf + len)`:

- `2`: `&&`, `||`, `;;`, `<<`, `>>`, `<&`, `>&`, `<>`, `>|`
- `1`: `|`, `&`, `;`, `<`, `>`, `(`, `)`
- `0`: otherwise (or empty).

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
