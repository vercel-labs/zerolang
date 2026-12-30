# yaml/classify_line@0.0.0

Classify a YAML 1.2 line `[line, line + len)`:
- `0`: blank or comment line (leading SP/HTAB followed by EOF, CR, LF, or `#`)
- `1`: document start marker `---` at column 0 (followed by EOF/SP/HTAB/CR/LF)
- `2`: document end marker `...` at column 0 (followed by EOF/SP/HTAB/CR/LF)
- `3`: block sequence entry (leading SP/HTAB followed by `-` then EOF/SP/HTAB/CR/LF)
- `4`: explicit mapping key indicator (leading SP/HTAB followed by `?` then EOF/SP/HTAB/CR/LF)
- `5`: directive line (`%` at column 0)
- `6`: mapping, flow collection, or scalar content line
