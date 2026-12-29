# icc_header_parse@0.0.0

Validate a 128-byte ICC v2–v5 color profile header at `[buf, buf + len)` (`len >= 128`, `align: 4`): `"acsp"` signature at byte 36, version major in `2..5`, big-endian `128 <= profile_size <= 16777216`, data color space (`"RGB "`=1, `"GRAY"`=2, `"CMYK"`=3, `"XYZ "`=4, `"Lab "`=5), and PCS (`"XYZ "`=1, `"Lab "`=2). Returns packed `(pcs_kind << 40) | (space_kind << 36) | (version_major << 32) | profile_size`, or `-1` on invalid or truncated headers.
