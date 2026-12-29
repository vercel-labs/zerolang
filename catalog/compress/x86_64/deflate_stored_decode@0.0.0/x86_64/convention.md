x86-64 leaf ABI: `rdi`=`dst` (span `src_len`), `rsi`=`src` (span `src_len`), `rdx`=`src_len` (disjoint `dst`/`src`), returns decoded byte count or `-1` in `rax`. Zero stack.
