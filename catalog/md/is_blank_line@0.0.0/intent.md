# md/is_blank_line@0.0.0

Return `1` if `[line, line + len)` is a CommonMark §2.2 blank line (every byte is SP `0x20`, HTAB `0x09`, LF `0x0A`, or CR `0x0D`, including `len == 0`), else `0`.
