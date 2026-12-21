# kv4

`kv4` stores up to 128 records in memory for one batch on stdin. Each key and
value is exactly four printable ASCII bytes (`0x20` through `0x7e`). Keys are
case-sensitive. A single space separates fields. Spaces within a field,
including leading and trailing spaces, count toward its four bytes.

| Command | Response |
| --- | --- |
| `PUT kkkk vvvv` | `OK` for insert or replacement, `FULL` for a new key at capacity |
| `GET kkkk` | `VALUE vvvv` or `MISS` |
| `DELETE kkkk` | `OK` or `MISS` |
| `QUIT` | Stop without a response and ignore subsequent input |

Input accepts LF, CRLF, or EOF after the last command. Each response ends
with LF. A malformed line produces `ERR` without changing the store. The
process exits with status 0 on EOF or `QUIT`, or 1 on a failed read or write.

For example, the second key below is `A BC` and its value is `X YZ`.

```text
PUT USER JOHN
PUT A BC X YZ
PUT USER JANE
GET USER
DELETE USER
GET USER
GET A BC
QUIT
```

```text
OK
OK
OK
VALUE JANE
OK
MISS
VALUE X YZ
```

The 567-byte static PIE contains a 176-byte ELF64 header and 391 bytes of
x86-64 code. The stack holds 32 bytes of scratch space and 128 eight-byte
records. A linear scan finds a key before the capacity check, so a full
table still accepts replacements. Deletion moves the last record into the
vacated slot to keep the live records contiguous.

Run the example tests on Linux x86-64 from the repository root:

```sh
node --test examples/kv4/tests/kv4.test.ts
```
