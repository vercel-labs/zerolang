# uuid-arm64/is_valid_urn@0.0.0

Validates a byte buffer as a 45-byte case-insensitive RFC 9562 URN UUID string (`urn:uuid:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
