# der/utctime_valid@0.0.0

Validate RFC 5280 §4.1.2.5.1 X.509 DER `UTCTime` content bytes `[buf, buf + len)`:
- `len == 13`, format `YYMMDDHHMMSSZ`
- Bytes `0..11` are ASCII digits `'0'..'9'`, byte `12 == 'Z'` (`0x5a`)
- Month `01..12`, Day `01..31`, Hour `00..23`, Minute `00..59`, Second `00..59`

Returns `1` if valid, else `0`. Pure leaf, 0 stack bytes.
