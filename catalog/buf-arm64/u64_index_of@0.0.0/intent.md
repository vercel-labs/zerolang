# buf-arm64/u64_index_of@0.0.0

Returns the first 0-based index (`0..len-1`) where `arr[i] == target` (`len <= 1024`), or `-1` if absent.

- Bounded loop, 0 stack bytes, 0 callee-saved registers modified.
