# path/dirname_len Proof Card

Single-pass bounded loop (`0 <= rdx <= rsi`), verified under `zerolang-leaf-v1` and proved against `spec.json` with Z3 5.4.1.

The byte fold tracks three unsigned fields in a u64. Bits 0–15 count
bytes scanned, bits 16–31 record the end of the last non-slash byte,
and bits 32–63 hold the directory prefix length. Each fits because the
profile bounds the input at 4096 bytes. A leading slash sets the root
length to one. At a new component after a separator, the previous
nonzero component end becomes the directory length. Earlier separators
retain their original byte positions.
