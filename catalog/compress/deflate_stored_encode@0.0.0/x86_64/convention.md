x86-64 leaf ABI: `rdi`=`dst` (span `src_len + 5`), `rsi`=`src` (span `src_len`), `rdx`=`src_len` (`0..4091`, disjoint `dst`/`src`), returns `src_len + 5` in `rax`. Zero stack.
