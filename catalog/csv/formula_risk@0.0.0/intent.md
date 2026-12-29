# csv/formula_risk@0.0.0

## x86_64

Return `1` if non-empty CSV field `[field, field + len)` begins with an OWASP CSV/spreadsheet formula-injection trigger character (`'='`, `'+'`, `'-'`, `'@'`, HTAB `0x09`, or CR `0x0D`), else `0`.

- ABI: `rdi = field` (readable, span `rsi`), `rsi = len` -> `rax = risky` (`0 | 1`).
- Edge cases: `""` -> `0`; `"=SUM(A1:A2)"`, `"+1"`, `"-2"`, `"@cmd"`, `"\t=1"`, `"\r=1"` -> `1`; `"normal"`, `"'=1"`, `"1+2"` -> `0`.

## arm64

Return `1` if non-empty CSV field `[field, field + len)` begins with an OWASP CSV/spreadsheet formula-injection trigger character (`'='`, `'+'`, `'-'`, `'@'`, HTAB `0x09`, or CR `0x0D`), else `0`.

- ABI: `x0 = field` (readable, span `x1`), `x1 = len` -> `x0 = risky` (`0 | 1`).
- Edge cases: `""` -> `0`; `"=SUM(A1:A2)"`, `"+1"`, `"-2"`, `"@cmd"`, `"\t=1"`, `"\r=1"` -> `1`; `"normal"`, `"'=1"`, `"1+2"` -> `0`.
