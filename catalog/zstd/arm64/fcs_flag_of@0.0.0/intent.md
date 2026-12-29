# zstd-arm64/fcs_flag_of@0.0.0

Extract RFC 8878 Zstandard Frame_Content_Size_Flag.

Extracts the 2-bit RFC 8878 §3.1.1.1.1 `Frame_Content_Size_Flag` (`(fhd >> 6) & 3`, `0..3`) from a Zstandard Frame_Header_Descriptor byte.
