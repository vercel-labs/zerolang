# der/len_parse@0.0.0

Parse a canonical X.690 §10.1 DER length field at `[buf, buf + len)` (short form `0x00..0x7f` or minimal long form `0x81..0x84` with parsed value `<= 0x7fffffff`, no indefinite `0x80`, no leading `0x00` byte, and `0x81` requiring `buf[1] >= 0x80`). Returns the parsed length (`0..2147483647`), or `-1` if invalid, non-minimal, `> 0x7fffffff`, or truncated.

Pure leaf, 0 stack bytes.
