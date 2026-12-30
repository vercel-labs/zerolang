# xml/classify_node@0.0.0

Classify the XML 1.0 construct starting at `[buf, buf + len)`:

- `0`: empty input (`len == 0`)
- `1`: start tag (`'<'` followed by ASCII `NameStartChar`)
- `2`: end tag (`"</"` followed by ASCII `NameStartChar`)
- `3`: comment (`"<!--"`)
- `4`: CDATA section (`"<![CDATA["`)
- `5`: processing instruction (`"<?"` followed by ASCII `NameStartChar`)
- `6`: DOCTYPE declaration (`"<!DOCTYPE"` followed by XML whitespace)
- `7`: character data (`buf[0] != '<'`)
- `-1`: malformed or truncated `'<'` construct
