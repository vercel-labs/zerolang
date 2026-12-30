# md/gfm_table_delim_align@0.0.0

Parse a GFM §4.10 table delimiter cell across `[cell, cell + len)`: optional SP/HTAB, optional leading `':'`, one or more `'-'`, optional trailing `':'`, optional SP/HTAB. Return `0` (invalid), `1` (default `---`), `2` (left `:---`), `3` (right `---:`), or `4` (center `:---:`).
