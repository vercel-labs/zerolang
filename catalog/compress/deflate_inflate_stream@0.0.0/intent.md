# compress/deflate_inflate_stream@0.0.0

Full RFC 1951 DEFLATE decompressor supporting all three valid block types (`BTYPE=00` uncompressed stored blocks with `LEN == ~NLEN` validation, `BTYPE=01` fixed Huffman codes per §3.2.6, and `BTYPE=10` dynamic Huffman codes with 19-symbol code-length RLE `16/17/18` per §3.2.7), multi-block streams through `BFINAL=1`, and LZ77 sliding-window back-references up to 32 KiB including overlapping RLE copies (`dist < len`). Pure integer with zero stack and zero `rodata`, using a caller-owned 4096-byte `scratch` buffer.

- `src`: `read` `src_len` bytes (`0..65536`) of raw RFC 1951 DEFLATE bitstream.
- `dst`: `readwrite` `dst_cap` bytes (`0..65536`) receiving decompressed bytes (read during LZ77 back-reference copy).
- `scratch`: `readwrite` `4096` bytes (`[0..767] ll_tbl`, `[768..1535] dist_tbl`, `[1536..2303] cl_tbl`, `[2304..2623] lens[320]`, `[2624..2687] state`).
- `state_out`: `write` `16` bytes (`[out_written:u32, bytes_consumed:u32, blocks_decoded:u32, status:u32]`).
- Returns `out_written` (`0..65536`) on complete decode, or `-1` on any malformed, oversubscribed, truncated, out-of-range distance, or output-overflow stream.
