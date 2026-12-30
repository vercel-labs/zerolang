# ulid/canonicalize_str@0.0.0

Canonicalizes a 26-byte Crockford Base32 ULID string `src[0..26)` into `dst[0..26)`: uppercases ASCII `'a'..'z'`, maps ambiguous `'I'`/`'i'`/`'L'`/`'l'` to `'1'` and `'O'`/`'o'` to `'0'`, rejects `'U'`/`'u'` and non-Crockford characters, and requires the canonical first character to lie in `'0'..'7'`.

- Atomic on error: leaves `dst` completely unmodified when returning `0`; writes all 26 canonical ASCII bytes and returns `1` on success.
- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
