# Calling Convention: cli/opt_short_has@0.0.0 (x86-64)

- Inputs: `rdi`=`arg`, `rsi`=`len` (`0..4096`), `rdx`=`flag` (`0..255`).
- Output: `rax` in `{0, 1}`.
- Clobbers: `rax`, `rcx`, `flags`. Stack: 0 bytes.
