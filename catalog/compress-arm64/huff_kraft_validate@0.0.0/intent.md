# huff_kraft_validate@0.0.0

Validate a canonical Huffman code-length table `lens[0..nsym)` (`nsym` in `0..512`, `max_bits` in `1..15`) using Kraft's inequality (`sum_{lens[i] > 0} 2^(max_bits - lens[i])` vs `2^max_bits`). Returns `0` for a complete canonical tree, `1` for a valid incomplete/under-subscribed tree, or `-1` if `max_bits` is outside `1..15`, any `lens[i] > max_bits`, or the tree is oversubscribed.
