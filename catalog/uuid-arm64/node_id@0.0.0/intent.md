# uuid-arm64/node_id@0.0.0

Extracts the 48-bit big-endian RFC 9562 `node` identifier from bytes `10..15` of a 16-byte UUID buffer.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
