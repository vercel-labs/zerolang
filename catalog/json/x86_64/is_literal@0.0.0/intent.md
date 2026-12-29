# json/is_literal

Match an exact RFC 8259 keyword literal at the start of `[buf, buf + len)` followed by EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`): returns `1` for `true`, `2` for `false`, `3` for `null`, or `0` otherwise.
