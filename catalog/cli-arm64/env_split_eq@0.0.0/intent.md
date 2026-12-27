# cli-arm64/env_split_eq@0.0.0

Validates that `entry[0..len)` begins with a POSIX environment variable name (`[A-Za-z_][A-Za-z0-9_]*`) followed immediately by `'='` (`0x3D`), returning the 0-based index of `'='` (`>= 1`) or `-1` if invalid or missing `'='`.
