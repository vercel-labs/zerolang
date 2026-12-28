# path/ext_off Proof Card

Single-pass bounded loop (`0 <= rdx <= rsi`), verified under `zerolang-leaf-v1` and proved against `spec.json` with Z3 5.4.1.

The result is the final dot strictly inside the last component, or
−1 when that component contains no such dot. The start of the last
component can equal the path length after a trailing slash. A dot at
the component start does not count.
