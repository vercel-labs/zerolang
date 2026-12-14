# Convention

| Item | Value |
| --- | --- |
| ABI | `zerolang-leaf-v1` |
| Input | `rdi` = buffer, `rsi` = length, `0 <= rsi <= 4096` |
| Result | `rax` = count, an unsigned value |
| Reads | `buf[0 .. len-1]`, one byte per iteration |
| Writes | accumulator `rax`, index `rdx`, scratch `rcx` |
| Stack | none |
| Saved registers | none touched |
| Side effects | none |
| Bounds | the loop guard is `rdx < rsi`; the read is `movzx ecx, byte [rdi+rdx]` |
| Size | 30 bytes |

## Adapting it

Offset 15 is the immediate of `cmp cl, 0x20`. Replace that one byte to count a different
value; the length of the routine does not change, and the branch displacement at
offset 30 does not move.
