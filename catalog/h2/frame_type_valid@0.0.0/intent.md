# h2/frame_type_valid@0.0.0

## x86_64

Return `1` if `t` (`0..255`) is a core RFC 9113 §6 HTTP/2 frame type (`0x00` DATA through `0x09` CONTINUATION), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0` (DATA), `4` (SETTINGS), `9` (CONTINUATION) -> `1`; `10`, `0xff` -> `0`.

## arm64

Return `1` if `t` (`0..255`) is a core RFC 9113 §6 HTTP/2 frame type (`0x00` DATA through `0x09` CONTINUATION), else `0`.

- ABI: `x0 = t` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0` (DATA), `4` (SETTINGS), `9` (CONTINUATION) -> `1`; `10`, `0xff` -> `0`.
