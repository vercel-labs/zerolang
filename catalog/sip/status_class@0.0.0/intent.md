# sip/status_class@0.0.0

## x86_64

Classify an RFC 3261 §21 SIP/RTSP response status code (`u32`): `100..699` -> `1..6` (including SIP `6xx` Global Failure), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = cls` (`0..6`).
- Edge cases: `99`->`0`; `180` (Ringing)->`1`; `200`->`2`; `302`->`3`; `486` (Busy)->`4`; `503`->`5`; `603` (Decline)->`6`; `700`->`0`.

## arm64

Classify an RFC 3261 §21 SIP/RTSP response status code (`u32`): `100..699` -> `1..6` (including SIP `6xx` Global Failure), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = cls` (`0..6`).
- Edge cases: `99`->`0`; `180` (Ringing)->`1`; `200`->`2`; `302`->`3`; `486` (Busy)->`4`; `503`->`5`; `603` (Decline)->`6`; `700`->`0`.
