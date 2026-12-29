# tap/line_kind@0.0.0

## x86_64

Classify a TAP v13/v14 line prefix: `1`=`"ok "`, `2`=`"not ok "`, `3`=`"1.."`, `4`=`"#"`, `5`=`"Bail out!"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..5`).
- Edge cases: empty -> `0`; `"# diag"`->`4`; `"ok 1"`->`1`; `"not ok 2"`->`2`; `"1..10"`->`3`; `"Bail out! oom"`->`5`; `"okay"`->`0`.

## arm64

Classify a TAP v13/v14 line prefix: `1`=`"ok "`, `2`=`"not ok "`, `3`=`"1.."`, `4`=`"#"`, `5`=`"Bail out!"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..5`).
- Edge cases: empty -> `0`; `"# diag"`->`4`; `"ok 1"`->`1`; `"not ok 2"`->`2`; `"1..10"`->`3`; `"Bail out! oom"`->`5`; `"okay"`->`0`.
