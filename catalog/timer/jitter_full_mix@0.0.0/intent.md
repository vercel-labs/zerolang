# timer/jitter_full_mix@0.0.0

## x86_64

Apply deterministic full-jitter backoff scaling `((u64)delay * (u64)(mix & 0xffff)) >> 16` without overflow or division.

- ABI: `rdi = delay` (`u32`), `rsi = mix` (`u32`) -> `rax = jittered` (`u32`, `<= delay`).

## arm64

- ABI: `x0 = delay`, `x1 = mix` -> `x0 = jittered`.

## wasm32

- ABI: `(delay: i32, mix: i32) -> jittered: i32`.
