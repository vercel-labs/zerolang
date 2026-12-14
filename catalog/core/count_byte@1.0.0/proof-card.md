# Proof card

## Correctness

`zero verify-leaf --file catalog/core/count_byte@1.0.0/x86_64.hex` accepts the bytes: 12
instructions, 1 loop, 3 branches, 0 stack bytes, and the external decoder agrees on all 12
instructions. `zero catalog validate --dir catalog/core/count_byte@1.0.0` accepts the
bundle.

The six public cases in `tests/public.json` pass when the routine is run through
`zero run-leaf`, including a 4096-byte input of spaces.

## Size

30 bytes.

## Measured

On Linux `x86_64`, Intel Xeon at 2.90 GHz:

| Check | Result |
| --- | --- |
| Verify | accepted, about 5 ms per run over 5 runs |
| Run, 4096-byte input | returned 4096, `wallUs` 3451 |

The `wallUs` figure covers the guest's start and teardown as well as the loop. No
comparison against a compiled C routine is recorded here.
