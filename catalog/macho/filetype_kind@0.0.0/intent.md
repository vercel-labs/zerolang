# macho/filetype_kind@0.0.0

## x86_64

Return `ft` if it is a defined Mach-O `filetype` (`1`=MH_OBJECT, `2`=MH_EXECUTE, …, `6`=MH_DYLIB, …, `12`=MH_FILESET), else `0`.

- ABI: `rdi = ft` (`u32`) -> `rax = kind` (`0..12`).
- Edge cases: `0`->`0`; `1`, `2`, `6`, `12` -> unchanged; `13`, `0xffffffff` -> `0`.

## arm64

Return `ft` if it is a defined Mach-O `filetype` (`1`=MH_OBJECT, `2`=MH_EXECUTE, …, `6`=MH_DYLIB, …, `12`=MH_FILESET), else `0`.

- ABI: `x0 = ft` (`u32`) -> `x0 = kind` (`0..12`).
- Edge cases: `0`->`0`; `1`, `2`, `6`, `12` -> unchanged; `13`, `0xffffffff` -> `0`.
