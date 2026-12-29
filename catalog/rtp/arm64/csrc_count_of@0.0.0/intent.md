# rtp-arm64/csrc_count_of@0.0.0

Extract 4-bit RFC 3550 RTP CSRC count from first byte.

Extracts the 4-bit Contributing Source (CSRC) count `b0 & 0x0f` (`0..15`) from an RTP header first byte.
