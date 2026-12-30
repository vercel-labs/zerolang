# rat/limb_mac_u32@0.0.0

Knuth Algorithm M exact 32-bit BigInt limb multiply-accumulate: compute `u64(a) * u64(m) + u64(acc) + u64(cin)` (`0..2^64 - 1`, never overflows `u64`), returning `(carry_out << 32) | digit`.

- ABI (x86_64): `rdi=a, rsi=m, rdx=acc, rcx=cin` (`u32`) -> `rax = prod` (`u64`).
- ABI (arm64): `x0=a, x1=m, x2=acc, x3=cin` (`u32`) -> `x0 = prod` (`u64`).
- ABI (wasm32): `(a: i32, m: i32, acc: i32, cin: i32) -> i64`.
