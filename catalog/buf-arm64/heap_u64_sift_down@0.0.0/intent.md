# buf-arm64/heap_u64_sift_down@0.0.0

Restores the binary min-heap property on 8-byte aligned `arr[0..count)` (`count <= 512`) by sifting element `idx` downward into its smaller child, returning its final index (`0..511`) or `-22` (`-EINVAL`) if `idx >= count`.

- 0 stack bytes, 0 callee-saved registers modified.
