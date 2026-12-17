# echo

- Total ELF64 size: **825 bytes** (176-byte static PIE header + 649 bytes x86-64 code)
- Behavior: writes its operands separated by single spaces followed by a newline, honouring leading `-n` (drop the newline), `-e` (decode escapes), `-E` (do not decode escapes), and combinations of those letters in one leading word. Escape decoding covers `\a`, `\b`, `\c` (stop all output), `\e`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\0NNN` and `\xHH`.
