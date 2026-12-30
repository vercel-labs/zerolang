# der/len_encode_size@0.0.0

Return the exact canonical X.690 §10.1 DER length-field byte size (`1..5`) for an unsigned 32-bit payload length `n` (`0..4294967295`):
- `0..127` -> `1`
- `128..255` -> `2`
- `256..65535` -> `3`
- `65536..16777215` -> `4`
- `16777216..4294967295` -> `5`

Pure leaf, 0 stack bytes.
