# ksuid-arm64/timestamp_unix@0.0.0

Reads the 32-bit big-endian KSUID timestamp from bytes `0..3` of a 20-byte KSUID and adds the KSUID epoch (`1400000000`), returning unsigned 64-bit Unix epoch seconds.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
