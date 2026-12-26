# utf8-arm64/decode_one@0.0.0

Decode the first strict RFC 3629 UTF-8 codepoint at `[buf, buf + len)` into `(codepoint << 3) | byte_len`, or `-1` on invalid/truncated/empty input.
