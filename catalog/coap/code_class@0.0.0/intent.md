# coap/code_class@0.0.0

## x86_64

Extract the 3-bit RFC 7252 §12.1 CoAP code class (`code >> 5`, `0..7`: `0`=Method/Empty, `2`=2.xx Success, `4`=4.xx Client Error, `5`=5.xx Server Error).

- ABI: `rdi = code` (`0..255`) -> `rax = cls` (`0..7`).
- Edge cases: `0x01` (GET)->`0`; `0x45` (2.05 Content)->`2`; `0x84` (4.04 Not Found)->`4`; `0xa0` (5.00)->`5`; `0xe1` (7.01 CSM)->`7`.

## arm64

Extract the 3-bit RFC 7252 §12.1 CoAP code class (`code >> 5`, `0..7`: `0`=Method/Empty, `2`=2.xx Success, `4`=4.xx Client Error, `5`=5.xx Server Error).

- ABI: `x0 = code` (`0..255`) -> `x0 = cls` (`0..7`).
- Edge cases: `0x01` (GET)->`0`; `0x45` (2.05 Content)->`2`; `0x84` (4.04 Not Found)->`4`; `0xa0` (5.00)->`5`; `0xe1` (7.01 CSM)->`7`.
