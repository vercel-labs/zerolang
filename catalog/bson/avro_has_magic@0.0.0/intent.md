# bson/avro_has_magic@0.0.0

Detect Apache Avro Object Container File v1 magic.

Checks whether `buf[0..len)` is at least 4 bytes and begins with `Obj\x01` (`4f 62 6a 01`) per Apache Avro 1.11.1.

## wasm32

Check `len >= 4 && buf[0..4] == "Obj\x01"`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
