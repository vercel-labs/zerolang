# flac-arm64/mp4_has_ftyp@0.0.0

Detect ISO BMFF / MP4 ftyp file type box signature.

Checks whether `buf[0..len)` is at least 12 bytes and has ASCII `ftyp` (`66 74 79 70`) at `buf[4..8]` per ISO/IEC 14496-12 §4.3.
