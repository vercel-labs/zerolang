# http/method_id@0.0.0

Classify an RFC 9110 / RFC 5789 HTTP method token spanning `[buf, buf + len)`.

- Standard methods: `GET=1`, `HEAD=2`, `POST=3`, `PUT=4`, `DELETE=5`, `CONNECT=6`, `OPTIONS=7`, `TRACE=8`, `PATCH=9`.
- Any other non-empty valid RFC 9110 §5.6.2 `1*tchar` method token returns `0`.
- Empty input or any non-`tchar` byte returns `-1`.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
