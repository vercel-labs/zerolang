# llm/bpe_merge_step@0.0.0

Single rank-ordered Hugging Face BPE merge step over an in-place `u32[n_toks]` token buffer.

- `toks`: read-write `u32[n_toks]` buffer (`n_toks <= 1024`).
- `merges`: read-only `(a: u32, b: u32, new_id: u32)[n_merges]` table (`n_merges <= 2048`), ordered by rank `0 .. n_merges - 1` (lowest rank = highest priority).
- Scans rules in ascending rank order; for the first rule `(a, b, new_id)` whose pair occurs adjacently in `toks`, compacts all non-overlapping left-to-right occurrences of `(a, b)` into `new_id` and returns the new token count (`< n_toks`).
- If `n_toks < 2`, `n_merges == 0`, or no rule matches, returns `n_toks` leaving all memory unchanged.
- Composes with `llm/bpe_pretok_next@0.0.0` to match Hugging Face `tokenizers` `ByteLevel` + `BPE` output bit-for-bit.
