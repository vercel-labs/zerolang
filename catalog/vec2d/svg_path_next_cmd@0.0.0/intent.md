# svg_path_next_cmd@0.0.0

Tokenize the next SVG path-data command starting at byte offset `pos` (`0..4096`) in `src[0..len)` (`len` in `0..4096`). Skips ASCII whitespace and commas, then classifies the next byte: returns `0` at EOF; `(11 << 24) | pos` without consuming if a number starts (`0-9`, `+`, `-`, `.`) to signal an implicit repeated command; `(cmd_code << 24) | (arg_count << 20) | (is_rel << 19) | (pos + 1)` for all 20 SVG commands (`M/m=1(2)`, `Z/z=2(0)`, `L/l=3(2)`, `H/h=4(1)`, `V/v=5(1)`, `C/c=6(6)`, `S/s=7(4)`, `Q/q=8(4)`, `T/t=9(2)`, `A/a=10(7)`); or `-1` on any invalid byte.
