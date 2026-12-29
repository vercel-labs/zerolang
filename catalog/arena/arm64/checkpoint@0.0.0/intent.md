# arena-arm64/checkpoint@0.0.0

Returns the current bump-pointer offset (`cur - base`, or `0` if `cur < base`) of an `arena_v1` header without modifying it.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
