# cose/tag_kind@0.0.0

Classify RFC 9052 CBOR COSE message tag.

Classifies RFC 9052 §2 COSE CBOR tags: `1`=COSE_Encrypt0 (`16`), `2`=COSE_Mac0 (`17`), `3`=COSE_Sign1 (`18`), `4`=COSE_Encrypt (`96`), `5`=COSE_Mac (`97`), `6`=COSE_Sign (`98`), else `0`.

## wasm32

Classify RFC 9052 §2 COSE CBOR tags (`16->1, 17->2, 18->3, 96->4, 97->5, 98->6, else 0`).

- ABI: `(tag: i32) -> result: i32`.
