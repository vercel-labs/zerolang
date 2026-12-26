# Intent: kv4

## Purpose

Demonstrate a bounded in-memory key-value store in a Linux x86-64 static PIE.
The program reads a batch from stdin and writes replies to stdout.

## Behavior and priorities

- Preserve all four printable ASCII bytes in each key and value, including spaces.
- Support PUT, GET, DELETE and QUIT. Reject malformed commands without changing records.
- Keep at most 128 records. Allow replacements at capacity and reuse space after deletion.
- Compare replies with literal cases and an independent TypeScript `Map`.

## Out of scope

Persistence across batches, concurrent clients and variable-length fields.
