# bson-arm64/avro_has_magic@0.0.0

Detect Apache Avro Object Container File v1 magic.

Checks whether `buf[0..len)` is at least 4 bytes and begins with `Obj\x01` (`4f 62 6a 01`) per Apache Avro 1.11.1.
