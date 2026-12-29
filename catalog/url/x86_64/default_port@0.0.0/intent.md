# url/default_port@0.0.0

Return the WHATWG URL Standard §4.3 default TCP port for ASCII case-insensitive scheme `[scheme, scheme + len)`: `http`/`ws` -> `80`, `https`/`wss` -> `443`, `ftp` -> `21`, else `0`.

- ABI: `rdi = scheme` (readable, span `rsi`), `rsi = len` -> `rax = port` (`0 | 21 | 80 | 443`).
- Edge cases: `"http"`, `"HTTP"`, `"ws"` -> `80`; `"https"`, `"HTTPS"`, `"WSS"` -> `443`; `"ftp"`, `"FTP"` -> `21`; `"file"`, `"mailto"`, `"httpx"`, `""` -> `0`.
