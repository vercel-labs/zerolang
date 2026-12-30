# utf16/bom_kind@0.0.0

## x86_64

Detect Unicode Byte Order Mark at `buf[0..len-1]`: `4`=UTF-32LE (`ff fe 00 00`), `5`=UTF-32BE (`00 00 fe ff`), `1`=UTF-8 (`ef bb bf`), `2`=UTF-16LE (`ff fe`), `3`=UTF-16BE (`fe ff`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..5`).

## arm64

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..5`).

## wasm32

- ABI: `(buf: i32, len: i32) -> kind: i32` (`0..5`).
