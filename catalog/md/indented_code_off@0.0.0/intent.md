# md/indented_code_off@0.0.0

Advance across leading ASCII spaces (`+1` column) and HTABs (to next multiple of 4 columns) in `[line, line + len)` until column `>= 4` is reached, returning that byte offset (`1..4`), or `-1` if EOF or another byte occurs before column 4.
