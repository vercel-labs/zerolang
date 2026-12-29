# cli/exit_status_from_err@0.0.0

## x86_64

Maps a 32-bit two's-complement library status or negative Linux errno (`edi`) to a POSIX exit code (`0..255`): `0 -> 0`, `1..255 -> status`, `-2` (`0xFFFFFFFE`, `-ENOENT`) or domain errors `-1016..-1001` (`0xFFFFFC08..0xFFFFFC17`) -> `2`, `-13` (`0xFFFFFFF3`, `-EACCES`) -> `126`, and all other negative or `> 255` values -> `1`.

## arm64

Maps a 32-bit two's-complement library status or negative Linux errno (`w0`) to a POSIX exit code (`0..255`): `0 -> 0`, `1..255 -> status`, `-2` (`0xFFFFFFFE`, `-ENOENT`) or domain errors `-1016..-1001` (`0xFFFFFC08..0xFFFFFC17`) -> `2`, `-13` (`0xFFFFFFF3`, `-EACCES`) -> `126`, and all other negative or `> 255` values -> `1`.

## wasm32

Maps a 32-bit two's-complement library status or negative Linux errno (`i32`) to a POSIX exit code (`0..255`): `0 -> 0`, `1..255 -> status`, `-2` (`0xFFFFFFFE`, `-ENOENT`) or domain errors `-1016..-1001` (`0xFFFFFC08..0xFFFFFC17`) -> `2`, `-13` (`0xFFFFFFF3`, `-EACCES`) -> `126`, and all other negative or `> 255` values -> `1`.
