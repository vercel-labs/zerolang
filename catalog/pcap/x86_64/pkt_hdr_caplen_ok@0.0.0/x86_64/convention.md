# pcap/pkt_hdr_caplen_ok x86-64 convention

- ABI: `rdi = caplen`, `rsi = origlen`, `rdx = snaplen` (`u32`) -> `rax = ok` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
