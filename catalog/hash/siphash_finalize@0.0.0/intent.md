# hash/siphash_finalize@0.0.0

Reduces a 32-byte `sip_state_v1` (`[v0, v1, v2, v3]`) to the final 64-bit SipHash tag `v0 ^ v1 ^ v2 ^ v3` without modifying the state buffer.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
