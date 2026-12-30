# tar/safe_path_check@0.0.0

Safe-extraction path guard (ZipSlip / TarSlip defense): return `1` if `[path, path + len)` is a safe relative archive entry path, or `0` if unsafe. Rejects empty paths, leading `'/'`, Windows drive prefixes (`X:`), NUL bytes (`0x00`), backslashes (`'\\'`), and any `".."` path segment (`".."`, `"../..."`, `".../.."`, `".../../..."`).

- ABI (x86_64): `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = safe` (`0 | 1`).
- ABI (arm64): `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = safe` (`0 | 1`).
- ABI (wasm32): `(path: i32, len: i32) -> i32` (`0 | 1`).
