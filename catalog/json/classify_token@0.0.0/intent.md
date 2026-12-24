# json/classify_token

Classify the first byte of `[buf, buf + len)` into a JSON token kind: `0` empty, `1` `{`, `2` `}`, `3` `[`, `4` `]`, `5` `"`, `6` number (`-` or `0`..`9`), `7` `t`, `8` `f`, `9` `n`, `10` `:`, `11` `,`, or `-1` for any other byte.
