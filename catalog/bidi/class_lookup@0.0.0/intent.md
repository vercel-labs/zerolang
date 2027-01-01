# bidi/class_lookup

Look up the Unicode 18.0.0 UAX #9 `Bidi_Class` property (including all `# @missing` default ranges for unassigned code points) for a Unicode scalar value `cp` using a sealed 3-stage lookup trie (`11,952` bytes: `L1[2176]` u8 + `L2[77*32]` u16 LE + `L3[303*16]` u8).

## Interface
`class_lookup(table, cp) -> cls`
- `table`: read-only pointer to the 11,952-byte 3-stage trie (`rodata.hex`).
- `cp`: Unicode code point (`0..0x10FFFF`; values above `0x10FFFF` return `0` / `L`).
- Returns `cls` in `0..22`:
  - `0=L, 1=R, 2=AL, 3=EN, 4=ES, 5=ET, 6=AN, 7=CS, 8=NSM, 9=B, 10=S, 11=WS, 12=ON`
  - `13=LRI, 14=RLI, 15=FSI, 16=PDI, 17=BN, 18=LRE, 19=RLE, 20=LRO, 21=RLO, 22=PDF`
