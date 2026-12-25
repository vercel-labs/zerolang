x86-64 leaf ABI: `rdi` = `buf`, `rsi` = `len`, returns signed header length (`10..len` or `-1`) in `rax`. Pure, zero stack.
