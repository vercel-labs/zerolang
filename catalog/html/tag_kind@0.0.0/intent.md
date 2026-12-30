# html/tag_kind@0.0.0

Classify an HTML5 markup prefix at `[buf, buf + len)`:

- `1`: start tag (`<` followed by ASCII alpha)
- `2`: end tag (`</` followed by ASCII alpha)
- `3`: comment (`<!--`)
- `4`: DOCTYPE (`<!DOCTYPE`, ASCII case-insensitive)
- `5`: CDATA section (`<![CDATA[`)
- `0`: plain text or unrecognized markup

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
