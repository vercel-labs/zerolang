# der/bit_string_valid@0.0.0

Validate X.690 §11.2.2 canonical DER BIT STRING content octets `[val, val + len)`:
- `len >= 1`, unused-bits prefix `unused = val[0] <= 7`
- If `len == 1`, `unused` must be `0`
- If `len >= 2`, the lowest `unused` bits of the final octet `val[len - 1]` must all be zero (`(val[len - 1] & ((1 << unused) - 1)) == 0`)

Returns `1` if canonical, else `0`. Pure leaf, 0 stack bytes.
