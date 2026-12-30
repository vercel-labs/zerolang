# gql/int_val_len@0.0.0

Return the byte length of a leading GraphQL §2.9.1 `IntValue` (`-?(0|[1-9][0-9]*)`) in `[buf, buf + len)`, enforcing the no-leading-zero rule (`01` -> `0`, `0` -> `1`, `-0` -> `2`, `-42` -> `3`, `-` -> `0`, `abc` -> `0`).

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
