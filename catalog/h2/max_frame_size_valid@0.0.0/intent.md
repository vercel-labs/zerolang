# h2/max_frame_size_valid@0.0.0

## x86_64

Return `1` if `size` (`0..4294967295`) is a legal RFC 9113 §6.5.2 `SETTINGS_MAX_FRAME_SIZE` value (`16384..16777215`, i.e., `2^14..2^24-1`), else `0`.

- ABI: `rdi = size` (`0..4294967295`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` if `size` is in `16384..16777215`, else `0`.

- ABI: `x0 = size` (`0..4294967295`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` if unsigned `size` is in `[16384, 16777215]`, else `0`.
