# xml/escape_byte@0.0.0

Write the XML 1.0 escaped representation of byte `ch` (`0..255`) into `[dst, dst + 6)` (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`, or raw byte `ch`) and return the number of bytes written (`1..6`).
