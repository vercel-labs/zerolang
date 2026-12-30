# pb/len_delim_total@0.0.0

Validate a Protocol Buffers wire-type-2 (LEN) length-delimited field value `[buf, buf + len)` (`len <= 4096`): decodes the 1..2-byte base-128 varint byte length `n` (`0..4094`) and checks `prefix_len + n <= len`. Returns the total byte span `prefix_len + n` (`1..len`), or `-1` if truncated or exceeding `len`.

Pure leaf, 0 stack bytes.
