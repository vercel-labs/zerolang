# mem-arm64/count_byte@0.0.0

Counts occurrences of a target byte value (`needle & 0xff`) across a caller-owned byte buffer `buf[0..len-1]`.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Pure read-only routine accepting arbitrary 1-byte alignment in any readable memory region.
