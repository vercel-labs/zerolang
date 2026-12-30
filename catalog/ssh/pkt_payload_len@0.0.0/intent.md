# ssh/pkt_payload_len@0.0.0

Validate an RFC 4253 §6 5-byte SSH binary packet prefix `[buf, buf + len)` (`len >= 5`, `pkt_len` in `12..35000`, `pad_len` in `4..pkt_len - 1`) and return the payload length `pkt_len - pad_len - 1` (`0..34995`), or `-1`.
