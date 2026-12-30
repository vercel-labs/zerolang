# diff/strip_path_prefix_off@0.0.0

Compute the 0-based byte offset in `path[0..len)` after stripping `p` leading slash-delimited path components (`patch -p<N>`):

- If `len == 0`, returns `-1`.
- If `p == 0`, returns `0`.
- Otherwise scans for the `p`-th `'/'` (`0x2f`) byte in `path[0..len)` and returns the offset immediately following it (`i + 1`) if `i + 1 < len`, else `-1` (fewer than `p` slashes or trailing slash with nothing after it).
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
