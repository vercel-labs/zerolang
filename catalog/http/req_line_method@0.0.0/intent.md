# http/req_line_method

Classify the RFC 9110 HTTP request method followed by ASCII space (`0x20`) at the start of `[buf, buf + len)`: `1` `GET `, `2` `POST `, `3` `PUT `, `4` `DELETE `, `5` `HEAD `, `6` `PATCH `, `7` `OPTIONS `, or `0` otherwise.
