# Intent

`count_byte` returns how many of the input bytes equal one constant, which is the space
byte `0x20` as shipped. Input is a read-only buffer of 0 to 4096 bytes.

## Behavior

| Input | Result |
| --- | --- |
| empty | 0 |
| `a b c` | 2 |
| three spaces | 3 |
| `ab` | 0 |

## Non-goals

No output, no memory writes, no stack use, and no input beyond `buf[0 .. len-1]`.

## Rulings

The count starts at 0 and every byte, including the last, is tested once. An author who
counts a different byte changes the immediate at offset 15 and nothing else.
