# hash-arm64/siphash_step_a@0.0.0

Executes the first half of one SipHash ARX SipRound (`v0+=v1; v1=rotl(v1,13)^v0; v0=rotl(v0,32); v2+=v3; v3=rotl(v3,16)^v2`) in place on 32-byte `sip_state_v1`, returning `0`.

- 0 stack bytes, 0 callee-saved registers modified.
