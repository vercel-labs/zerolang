# arena-arm64/remaining@0.0.0

Returns the remaining free bytes (`end - cur`, or `0` if `end < cur`) of an `arena_v1` header without modifying it.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
