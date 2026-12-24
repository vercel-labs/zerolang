# json/number_end

Scan an RFC 8259 JSON number (`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`) starting at `buf[0..len)`, stopping at EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`). Returns the byte offset immediately after the number (`1..len`), or `-1` if invalid.
