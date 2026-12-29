# pe/is_dll_char@0.0.0

Return `1` if COFF `Characteristics` (`u16`) has `IMAGE_FILE_DLL` (`0x2000`) set, else `0`.

- ABI: `rdi = chars` (`u16`) -> `rax = is_dll` (`0 | 1`).
- Edge cases: `0x0022` (EXE)->`0`; `0x2022` (DLL)->`1`; `0xdfff` (all bits except DLL)->`0`; `0x2000`->`1`.
