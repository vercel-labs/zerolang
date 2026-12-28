# gzip-arm64/os_kind@0.0.0

Classify RFC 1952 GZIP header OS byte.

Classifies RFC 1952 §2.3.1 OS byte: `1`=FAT/NTFS (`0`, `11`), `2`=Unix (`3`), `3`=Mac/macOS (`7`, `19`), `4`=Unknown (`255`), else `0`.
