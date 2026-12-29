# gzip-arm64/has_magic@0.0.0

Detect RFC 1952 GZIP DEFLATE header magic.

Checks whether `buf[0..len)` is at least 10 bytes and begins with RFC 1952 §2.3.1 ID1=`0x1f`, ID2=`0x8b`, CM=`0x08` (DEFLATE).
