# der/null_check@0.0.0

Return `1` if `[buf, buf + len)` starts with a canonical X.690 §8.8 DER NULL TLV (`len >= 2 && buf[0] == 0x05 && buf[1] == 0x00`), else `0`.

Pure leaf, 0 stack bytes.
