# path/has_dotdot Proof Card

Single-pass bounded loop (`0 <= rdx <= rsi`), verified under `zerolang-leaf-v1` and proved against `spec.json` with Z3 5.4.1.

At a slash or the end of the path, the preceding component matches
only when it consists of exactly two dots. The loop excludes earlier
matches and classifies the current component in r8 as empty (0), one
dot (1), two dots (2) or other (3).
