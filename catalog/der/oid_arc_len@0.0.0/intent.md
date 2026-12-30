# der/oid_arc_len@0.0.0

Validate and measure one X.690 §8.19 DER OBJECT IDENTIFIER base-128 subidentifier arc at `[buf, buf + len)`:
- Rejects leading `0x80` (non-minimal zero padding)
- Accepts 1..5 bytes (`<= 35` bits) ending with the first byte `< 0x80`
- Returns the arc's byte length (`1..5`), or `-1` if empty, non-minimal, truncated, or exceeding 5 bytes

Pure leaf, 0 stack bytes.
