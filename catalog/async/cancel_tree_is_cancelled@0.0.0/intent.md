# async/cancel_tree_is_cancelled@0.0.0

Cycle-safe bounded ancestor walk (`<= n` hops) returning `1` if task `idx` or any ancestor in `parent[0 .. n)` has bit 0 set in `flags[0 .. n)`, else `0`. Pure read-only.
