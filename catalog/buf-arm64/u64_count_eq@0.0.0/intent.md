# buf-arm64/u64_count_eq@0.0.0

Counts how many elements in `arr[0..len)` (`len <= 1024`) equal `target`, returning `0..len`.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
