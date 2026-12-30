# ssh/pkt_msg_type@0.0.0

Extract the RFC 4253 §6 SSH message type byte (`buf[5]`, `0..255`) from a valid binary packet prefix `[buf, buf + len)` (`len >= 6`, `pkt_len` in `12..35000`, `pad_len` in `4..pkt_len - 2` so payload has at least 1 byte), returning `-1` if short or malformed.
