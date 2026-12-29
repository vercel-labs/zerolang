# tcp/data_offset_bytes@0.0.0

## x86_64

Return the RFC 9293 §3.1 TCP header length in bytes (`((buf[12] >> 4) & 0xf) * 4`, valid `20..60`) when `len >= 20` and `hdr_len <= len`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = hdr_len` (`-1 | 20..60`).
- Edge cases: `len=19`->`-1`; `doff=4` (`16 < 20`)->`-1`; `doff=5` (`20B`)->`20`; `doff=8` (`32B`) with `len=32`->`32`, with `len=28`->`-1`; `doff=15` (`60B`)->`60`.

## arm64

Return the RFC 9293 §3.1 TCP header length in bytes (`((buf[12] >> 4) & 0xf) * 4`, valid `20..60`) when `len >= 20` and `hdr_len <= len`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = hdr_len` (`-1 | 20..60`).
- Edge cases: `len=19`->`-1`; `doff=4` (`16 < 20`)->`-1`; `doff=5` (`20B`)->`20`; `doff=8` (`32B`) with `len=32`->`32`, with `len=28`->`-1`; `doff=15` (`60B`)->`60`.
