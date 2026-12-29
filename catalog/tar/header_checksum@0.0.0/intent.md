# tar/header_checksum@0.0.0

## x86_64

Compute the standard unsigned POSIX tar 512-byte header checksum over `[hdr, hdr + 512)` (treating the 8-byte checksum field `hdr[148..156)` as ASCII spaces `0x20`), or return `-1` if `len != 512`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = chksum` (`-1` or `256..130560`).
- Edge cases: `<512` bytes -> `-1`; all-zero 512-byte block -> `256` (`8 * 0x20`); non-zero bytes inside `hdr[148..156)` are ignored and replaced by `0x20`.

## arm64

Compute the standard unsigned POSIX tar 512-byte header checksum over `[hdr, hdr + 512)` (treating the 8-byte checksum field `hdr[148..156)` as ASCII spaces `0x20`), or return `-1` if `len != 512`.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = chksum` (`-1` or `256..130560`).
- Edge cases: `<512` bytes -> `-1`; all-zero 512-byte block -> `256` (`8 * 0x20`); non-zero bytes inside `hdr[148..156)` are ignored and replaced by `0x20`.
