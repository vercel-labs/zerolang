# compress/deflate_compress_lz77_huff@0.0.0

RFC 1951 DEFLATE compressor combining a 4096-entry LZ77 hash-table match finder (32 KiB sliding window, matches length 3..258), exact RFC 1951 §3.2.6 Fixed Huffman coding (`BTYPE=01`), and automatic RFC 1951 §3.2.4 Stored-block fallback (`BTYPE=00`) when incompressible inputs would exceed `src_len + 5` bytes.

## Interface
`deflate_compress_lz77_huff(src, src_len, dst, dst_cap, scratch) -> i64`
- `src` (`*const u8`, `src_len <= 262144` / 256 KiB): uncompressed input bytes.
- `dst` (`*mut u8`, `dst_cap <= 524288` / 512 KiB): output buffer for raw RFC 1951 DEFLATE stream.
- `scratch` (`*mut u8[16384]`): caller-supplied 4096 × `u32` hash table (`head[4096]`), zeroed on entry.
- Returns compressed byte length on success, or `-1` on invalid capacity or insufficient `dst_cap`.
