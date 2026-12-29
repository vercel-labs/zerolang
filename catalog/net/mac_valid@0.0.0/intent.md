# net/mac_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid 17-byte IEEE 802 / EUI-48 MAC address (`XX:XX:XX:XX:XX:XX` or `XX-XX-XX-XX-XX-XX` with consistent `:` or `-` separators and ASCII hex digits), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"00:1A:2b:3c:4D:5e"` -> `1`; `"ff-ff-ff-ff-ff-ff"` -> `1`; mixed `"00:11-22:33:44:55"` -> `0`; non-hex `'g'` -> `0`; wrong length -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid 17-byte IEEE 802 / EUI-48 MAC address (`XX:XX:XX:XX:XX:XX` or `XX-XX-XX-XX-XX-XX` with consistent `:` or `-` separators and ASCII hex digits), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"00:1A:2b:3c:4D:5e"` -> `1`; `"ff-ff-ff-ff-ff-ff"` -> `1`; mixed `"00:11-22:33:44:55"` -> `0`; non-hex `'g'` -> `0`; wrong length -> `0`.
