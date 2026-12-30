# ssh/pkt_padding_len@0.0.0

Compute the RFC 4253 §6 SSH binary packet random padding byte count (`4..19`) for `payload_len` (`0..32768`) and cipher `block_size` (`8` or `16`) such that `(5 + payload_len + pad_len) % block_size == 0` and `pad_len >= 4`, returning `-1` if `payload_len > 32768` or `block_size` is not `8` or `16`.
