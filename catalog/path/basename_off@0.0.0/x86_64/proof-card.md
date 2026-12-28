# path/basename_off Proof Card

Single-pass bounded loop (`0 <= rdx <= rsi`), verified under `zerolang-leaf-v1` and proved against `spec.json` with Z3 5.4.1.

The offset starts a non-slash component, or is zero. No slash followed
by a non-slash byte occurs later. The loop maintains both conditions
over the scanned prefix and tracks whether its last byte was a slash.
