# imap/ftp_code_class@0.0.0

Classify RFC 959 FTP 3-digit reply code.

Classifies RFC 959 §4.2 FTP reply codes: `1`=1xx Preliminary, `2`=2xx Completion, `3`=3xx Intermediate, `4`=4xx Transient Negative, `5`=5xx Permanent Negative, else `0`.

## wasm32

Classify FTP 3-digit reply code `100..599 -> 1..5`, else `0`.

- ABI: `(code: i32) -> result: i32`.
