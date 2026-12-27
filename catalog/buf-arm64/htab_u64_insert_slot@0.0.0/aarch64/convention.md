# buf-arm64/htab_u64_insert_slot AArch64 convention

- Parameters: `x0` = `states`, `x1` = `keys`, `x2` = `cap`, `x3` = `start_idx`, `x4` = `target_key`.
- Return: `x0` = `slot_or_err`.
- Clobbers: x0, x5, x6, x7, x8, x9, flags. Preserves: x1, x2, x3, x4, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
