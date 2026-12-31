# json/unescaped_len@0.0.0

## x86_64

Scan `[buf, buf + len)` and return the length of the longest leading prefix of bytes that do not require escaping inside an RFC 8259 §7 JSON string (stopping before any control byte `0x00..0x1F`, quotation mark `0x22`, or reverse solidus `0x5C`).

- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
- Returns `0..len` in `rax`.

## arm64

Scan `[buf, buf + len)` and return the length of the longest leading prefix of bytes that do not require escaping inside an RFC 8259 §7 JSON string (stopping before any control byte `0x00..0x1F`, quotation mark `0x22`, or reverse solidus `0x5C`).

- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
- Returns `0..len` in `x0`.

## wasm32

Scan `[buf, buf + len)` and return the length of the longest leading prefix of bytes that do not require escaping inside an RFC 8259 §7 JSON string (stopping before any control byte `0x00..0x1F`, quotation mark `0x22`, or reverse solidus `0x5C`).

- Pure, bounded loop (`<= len` iterations), 1 linear memory page, zero side effects.
