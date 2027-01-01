# llm/bpe_merge_step@0.0.0

Single rank-ordered Hugging Face BPE merge step over an in-place `u32[256]` token workspace.

- `toks`: read-write 1024-byte `u32[256]` workspace holding `n_toks` active tokens (`0 <= n_toks <= 256`); bytes outside `[0, 4 * n_toks)` are never modified.
- `merges`: read-only `(a: u32, b: u32, new_id: u32)[n_merges]` table (`0 <= n_merges <= 512`), ordered by rank `0 .. n_merges - 1` (lowest rank = highest priority).
- Scans rules in ascending rank order; for the first rule `(a, b, new_id)` whose pair occurs adjacently in `toks[0 .. n_toks - 1]`, compacts all non-overlapping left-to-right occurrences of `(a, b)` into `new_id` and returns the new token count (`< n_toks`).
- If `n_toks < 2`, `n_merges == 0`, or no rule matches, returns `n_toks` leaving all memory unchanged.
- On `wasm32`, inputs outside the contract bounds (`n_toks > 256`, `n_merges > 512`, `toks > 61432`, or `merges > 40944`) return `0` without touching linear memory.
- Composes with `llm/bpe_pretok_next@0.0.0` to match Hugging Face `tokenizers` `ByteLevel` + `BPE` output bit-for-bit.
