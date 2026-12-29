# pcap/pkt_hdr_caplen_ok@0.0.0

Return `1` if a PCAP packet record's lengths satisfy `snaplen > 0`, `caplen <= origlen`, and `caplen <= snaplen`, else `0`.

- ABI: `rdi = caplen`, `rsi = origlen`, `rdx = snaplen` (`u32`) -> `rax = ok` (`0 | 1`).
- Edge cases: `snaplen == 0` -> `0`; `caplen > origlen` -> `0`; `caplen > snaplen` -> `0`; `caplen == origlen == snaplen == 65535` -> `1`.
