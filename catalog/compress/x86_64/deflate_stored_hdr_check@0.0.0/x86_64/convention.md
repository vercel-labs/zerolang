x86-64 leaf ABI: `rdi` = `buf`, `rsi` = `len`, returns signed payload length (`0..len-5` or `-1`) in `rax`. Pure, zero stack.
