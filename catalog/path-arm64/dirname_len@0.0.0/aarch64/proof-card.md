Tier P2 (`proved`) under `zerolang-leaf-arm64-v1` with Z3 5.4.1.

A zero result covers empty paths and single relative components.
A root prefix covers absolute paths with at most one component.
Otherwise the result ends immediately before the separator run that
precedes the last component. The reverse scan preserves earlier
separator positions in the byte count.
