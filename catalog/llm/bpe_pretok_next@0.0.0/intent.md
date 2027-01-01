# llm/bpe_pretok_next

Hugging Face GPT-2 ByteLevel pre-tokenizer piece scanner (`'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+`) on ASCII byte buffers (`len: 0..4096`).

Returns `0` iff `len == 0`, else the exact byte length `1 <= piece_len <= len` of the next pre-token piece starting at `buf[0]`.
Clean-room read-only implementation (`stack_bytes: 0`), formally proved universally over all inputs in Z3 across `x86_64`, `arm64`, and `wasm32`.
