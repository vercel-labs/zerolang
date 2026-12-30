# tls/inner_plaintext_unpad@0.0.0

RFC 8446 §5.4 `TLSInnerPlaintext` unpadder: scans `[buf, buf + len)` to locate the rightmost non-zero byte (the inner `ContentType`, after stripping arbitrary trailing `0x00` padding). Returns its byte index (`0..len - 1`, equal to the stripped plaintext length) if a non-zero byte exists and is a valid TLS `ContentType` (`20..24`), or `-1` if `len == 0`, all bytes are zero, or the rightmost non-zero byte is outside `20..24`.

Pure leaf, 0 stack bytes.
