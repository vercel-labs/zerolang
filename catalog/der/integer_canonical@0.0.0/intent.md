# der/integer_canonical@0.0.0

Validate X.690 §8.3.2 minimal two's-complement DER INTEGER content octets `[val, val + len)`: returns `1` iff `len >= 1` and, when `len >= 2`, the leading 9 bits are neither all-zero (`val[0] == 0x00 && (val[1] & 0x80) == 0`) nor all-one (`val[0] == 0xff && (val[1] & 0x80) != 0`), else `0`.

Pure leaf, 0 stack bytes.
