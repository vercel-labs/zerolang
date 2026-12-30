# ini/trim_lws_off@0.0.0

Return the 0-based byte offset of the first non-horizontal-whitespace byte (skipping `' '` and `'\t'`) in `[buf, buf + len)`, or `len` if all bytes are spaces/tabs.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
