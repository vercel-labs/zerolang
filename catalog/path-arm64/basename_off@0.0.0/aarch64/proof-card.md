Tier P2 (`proved`) under `zerolang-leaf-arm64-v1` with Z3 5.4.1.

The trim loop discards trailing slashes. The reverse scan excludes
later component starts, so the result is the final component's start
or zero if there is no such boundary.
