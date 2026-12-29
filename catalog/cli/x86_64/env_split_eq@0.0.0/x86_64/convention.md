# x86-64 Convention: cli/env_split_eq@0.0.0

- Inputs: `rdi` = `entry`, `rsi` = `len` (`0..profile.max_input_bytes`)
- Output: `rax` = index of `'='` (`1..len-1`) on valid POSIX env assignment, or `-1`
- Clobbers: `rax`, `rcx`, `rdx`, `flags`. Stack: 0 B.
