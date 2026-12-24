# codec/csv_next_field_len

Return the byte length of the next RFC 4180 CSV field at the start of `[buf, buf + len)` (unquoted up to `,`/`\r`/`\n`/EOF, or quoted `"..."` with escaped `""` quotes followed by `,`/`\r`/`\n`/EOF), or `-1` on an unclosed or malformed quoted field.

- ABI: `rdi = buf`, `rsi = len` -> `rax = field_len (-1 | 0..len)`.
