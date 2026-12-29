# tls/is_client_hello@0.0.0

## x86_64

Return `1` if `len >= 9` and `[buf, buf + len)` starts with a valid TLS Handshake record (`content_type=22`, legacy record version `0x0300..0x0303`, record payload length `4..18432`) whose first handshake message is `ClientHello` (`buf[5] == 1`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<9` bytes -> `0`; TLS 1.0/1.2 record carrying ClientHello -> `1`; ServerHello (`buf[5]==2`) -> `0`; record length `3` (<4-byte handshake hdr) -> `0`; ApplicationData (`23`) -> `0`.

## arm64

Return `1` if `len >= 9` and `[buf, buf + len)` starts with a valid TLS Handshake record (`content_type=22`, legacy record version `0x0300..0x0303`, record payload length `4..18432`) whose first handshake message is `ClientHello` (`buf[5] == 1`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<9` bytes -> `0`; TLS 1.0/1.2 record carrying ClientHello -> `1`; ServerHello (`buf[5]==2`) -> `0`; record length `3` (<4-byte handshake hdr) -> `0`; ApplicationData (`23`) -> `0`.
