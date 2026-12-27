# cron-arm64/field_chars_valid@0.0.0

Validates a non-empty ASCII POSIX numeric cron field expression (`0-9`, `*`, `,`, `-`, `/`) with structural checks rejecting leading/trailing/consecutive separators and `*` adjacent to digits or `*`, returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
