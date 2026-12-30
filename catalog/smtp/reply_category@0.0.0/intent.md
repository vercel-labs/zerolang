# smtp/reply_category@0.0.0

Extract the RFC 5321 §4.2.1 second-digit reply category (`0` syntax, `1` information, `2` connections, `3..4` unspecified, `5` mail system) from a valid SMTP reply code (`200..259`, `300..359`, `400..459`, or `500..559`), returning `-1` otherwise.
