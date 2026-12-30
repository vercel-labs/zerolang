# ini/key_valid@0.0.0

Validate an INI / `.env` key identifier in `[buf, buf + len)` matching `[A-Za-z_][A-Za-z0-9_.-]*`, returning `1` when valid and `0` otherwise.

- Rejects empty keys, leading digits/dots/hyphens, whitespace, `'='`, `':'`, `'#'`, `';'`, and control bytes.
- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
