# hash-arm64/siphash_step_b@0.0.0

Executes the second half of one SipHash ARX SipRound (`v0+=v3; v3=rotl(v3,21)^v0; v2+=v1; v1=rotl(v1,17)^v2; v2=rotl(v2,32)`) in place on 32-byte `sip_state_v1`, returning `0`.

- 0 stack bytes, 0 callee-saved registers modified.
