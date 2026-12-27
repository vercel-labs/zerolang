# buf-arm64/heap_u64_sift_up@0.0.0

Restores the binary min-heap property on 8-byte aligned `arr[0..count)` (`count <= 512`) by sifting element `idx` upward toward root `0`, returning its final index (`0..511`) or `-22` (`-EINVAL`) if `idx >= count`.

- 0 stack bytes, 0 callee-saved registers modified.
