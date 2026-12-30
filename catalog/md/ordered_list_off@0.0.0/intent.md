# md/ordered_list_off@0.0.0

Return the byte offset of item content after a CommonMark §5.2 ordered list marker (`0..3` leading spaces, `1..9` ASCII digits `'0'..'9'`, delimiter `'.'` or `')'`, followed by SP, HTAB, CR, LF, or EOF; advances past one optional SP or HTAB), or `-1`.
