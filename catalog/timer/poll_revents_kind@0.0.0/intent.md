# timer/poll_revents_kind@0.0.0

## x86_64

Classify a Linux `poll(2)`/`epoll` `revents` bitmask by highest priority: `5`=POLLNVAL (`0x20`), `4`=POLLERR (`0x08`), `3`=POLLHUP (`0x10`), `1`=POLLIN (`0x01`), `2`=POLLOUT (`0x04`), else `0`.

- ABI: `rdi = revents` (`0..65535`) -> `rax = kind` (`0..5`).
- Edge cases: `0`->`0`; `POLLIN|POLLOUT` (`0x05`)->`1`; `POLLIN|POLLHUP` (`0x11`)->`3`; `POLLERR|POLLHUP` (`0x18`)->`4`; `POLLNVAL` (`0x20`)->`5`.

## arm64

Classify a Linux `poll(2)`/`epoll` `revents` bitmask by highest priority: `5`=POLLNVAL (`0x20`), `4`=POLLERR (`0x08`), `3`=POLLHUP (`0x10`), `1`=POLLIN (`0x01`), `2`=POLLOUT (`0x04`), else `0`.

- ABI: `x0 = revents` (`0..65535`) -> `x0 = kind` (`0..5`).
- Edge cases: `0`->`0`; `POLLIN|POLLOUT` (`0x05`)->`1`; `POLLIN|POLLHUP` (`0x11`)->`3`; `POLLERR|POLLHUP` (`0x18`)->`4`; `POLLNVAL` (`0x20`)->`5`.

## wasm32

Classify Linux `poll`/`epoll` `revents` bitmask by highest priority (`5`=POLLNVAL, `4`=POLLERR, `3`=POLLHUP, `1`=POLLIN, `2`=POLLOUT, else `0`).

- ABI: `(revents: i32) -> kind: i32`.
