# utf16/is_noncharacter@0.0.0

## x86_64

Return `1` if `cp` is one of the 66 Unicode noncharacters (`U+FDD0..U+FDEF`, or `U+nFFFE`/`U+nFFFF` for planes `0..16`), else `0`.

- ABI: `rdi = cp` (`u32`) -> `rax = nonchar` (`0 | 1`).

## arm64

Return `1` if `cp` is one of the 66 Unicode noncharacters (`U+FDD0..U+FDEF`, or `U+nFFFE`/`U+nFFFF` for planes `0..16`), else `0`.

- ABI: `x0 = cp` (`u32`) -> `x0 = nonchar` (`0 | 1`).

## wasm32

Return `1` if `cp` is one of the 66 Unicode noncharacters (`U+FDD0..U+FDEF`, or `U+nFFFE`/`U+nFFFF` for planes `0..16`), else `0`.

- ABI: `(cp: i32) -> nonchar: i32` (`0 | 1`).
