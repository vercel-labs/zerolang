# der/gentime_valid@0.0.0

Validate RFC 5280 §4.1.2.5.2 X.509 DER `GeneralizedTime` content bytes `[buf, buf + len)`:
- `len == 15`, format `YYYYMMDDHHMMSSZ`
- Bytes `0..13` are ASCII digits `'0'..'9'`, byte `14 == 'Z'` (`0x5a`)
- Month `01..12`, Day `01..31`, Hour `00..23`, Minute `00..59`, Second `00..59`

Returns `1` if valid, else `0`. Pure leaf, 0 stack bytes.
