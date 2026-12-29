# arch-arm64/javaclass_has_magic@0.0.0

Detect JVMS Java ClassFile 0xCAFEBABE magic.

Checks whether `buf[0..len)` is at least 10 bytes (JVMS §4.1 min header) and begins with `ca fe ba be`.
