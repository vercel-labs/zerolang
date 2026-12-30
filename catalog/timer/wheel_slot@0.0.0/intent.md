# timer/wheel_slot@0.0.0

## x86_64

Compute the timer-wheel bucket index `tick & mask` (`0..65535`) for a power-of-two wheel mask (`<= 65535`).

- ABI: `rdi = tick` (`u64`), `rsi = mask` (`0..65535`) -> `rax = slot` (`0..65535`).
- Edge cases: `(0, 255)`->`0`; `(256, 255)`->`0`; `(0x123456789, 255)`->`0x89`; `(65535, 65535)`->`65535`.

## arm64

Compute the timer-wheel bucket index `tick & mask` (`0..65535`) for a power-of-two wheel mask (`<= 65535`).

- ABI: `x0 = tick` (`u64`), `x1 = mask` (`0..65535`) -> `x0 = slot` (`0..65535`).
- Edge cases: `(0, 255)`->`0`; `(256, 255)`->`0`; `(0x123456789, 255)`->`0x89`; `(65535, 65535)`->`65535`.

## wasm32

Compute the timer-wheel bucket index `(tick & mask) & 0xffff`.

- ABI: `(tick: i64, mask: i32) -> slot: i32`.
