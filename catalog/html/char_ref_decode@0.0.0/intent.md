# html/char_ref_decode@0.0.0

Decode a leading HTML5 character reference at `[buf, buf + len)` (`align: 1`) into disjoint 8-byte `u32[2]` output `out` (`align: 4`):

- Supports the 5 core named references (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`), decimal numeric references (`&#NNN;`), and hexadecimal numeric references (`&#xHHH;` / `&#XHHH;`).
- Rejects codepoints `0`, `> 0x10ffff`, and UTF-16 surrogates (`0xd800..0xdfff`).
- On match, writes `out[0] = codepoint` and `out[1] = consumed_bytes` and returns `1`.
- On non-match or invalid reference, leaves `out` unmodified and returns `0`.

Formally proved on `x86_64`/`arm64` for return bounds (`0..1`) and write-frame safety (`frame_outside(out, 0, 8)`), and on `wasm32` for return bounds (`0..1`); decoded codepoints and consumed byte counts are verified by live test cases across all three architectures.
