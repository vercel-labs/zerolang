# tls/handshake_type_valid@0.0.0

## x86_64

Return `1` if `ht` (`0..255`) is a standard RFC 5246 / 8446 TLS HandshakeType (`{1, 2, 4, 8, 11..16, 20, 24}`), else `0`.

- ABI: `rdi = ht` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `1` (ClientHello), `2` (ServerHello), `8` (EncryptedExtensions), `11` (Certificate), `20` (Finished), `24` (KeyUpdate) -> `1`; `0`, `3`, `10`, `25`, `255` -> `0`.

## arm64

Return `1` if `ht` (`0..255`) is a standard RFC 5246 / 8446 TLS HandshakeType (`{1, 2, 4, 8, 11..16, 20, 24}`), else `0`.

- ABI: `x0 = ht` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `1` (ClientHello), `2` (ServerHello), `8` (EncryptedExtensions), `11` (Certificate), `20` (Finished), `24` (KeyUpdate) -> `1`; `0`, `3`, `10`, `25`, `255` -> `0`.
