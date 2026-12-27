#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"

PAIRS=30
AA_PAIRS=10
ITERS=64
if [ "${1:-}" = "--quick" ]; then
  PAIRS=6
  AA_PAIRS=4
  ITERS=16
fi

if [ -n "${ZERO_BIN:-}" ]; then
  ZERO=("$ZERO_BIN")
elif [ -x "$ROOT/dist/zero" ]; then
  ZERO=("$ROOT/dist/zero")
elif command -v zero >/dev/null 2>&1; then
  ZERO=("$(command -v zero)")
else
  ZERO=(node "$ROOT/src/cli.ts")
fi

CC="${CC:-$(command -v clang || command -v gcc || command -v cc || true)}"
if [ -z "$CC" ]; then
  echo "error: need clang, gcc, or cc on PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: need python3 on PATH" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

HEX="$DIR/src/x86_64/adler32_avx2.hex"
LEAF="$TMP/adler32_avx2.bin"

echo "==> 1. Verify and test the zerolang routine"
"${ZERO[@]}" verify-leaf --profile zerolang-avx2-v1 --file "$HEX" --compact
"${ZERO[@]}" lint --file "$HEX" --compact
"${ZERO[@]}" run-leaf --profile zerolang-avx2-v1 --file "$HEX" \
  --case "=1" \
  --case "61=6422626" \
  --case "616263=38600999" \
  --case "57696b697065646961=300286872" \
  --compact
"${ZERO[@]}" pack --file "$HEX" --out "$LEAF" --compact

echo "==> 2. Build and benchmark C host ($($CC --version | head -n 1))"
"$CC" -O3 -std=c11 "$DIR/hosts/c/adler32.c" -o "$TMP/adler32_c"
python3 "$DIR/bench.py" \
  --host "C" \
  --bin "$TMP/adler32_c" \
  --leaf "$LEAF" \
  --iters "$ITERS" \
  --aa-pairs "$AA_PAIRS" \
  --pairs "$PAIRS" \
  --json-out "$TMP/c.json"

if command -v rustc >/dev/null 2>&1; then
  echo "==> 3. Build and benchmark Rust host ($(rustc --version))"
  rustc -O "$DIR/hosts/rust/adler32.rs" -o "$TMP/adler32_rs"
  python3 "$DIR/bench.py" \
    --host "Rust" \
    --bin "$TMP/adler32_rs" \
    --leaf "$LEAF" \
    --iters "$ITERS" \
    --aa-pairs "$AA_PAIRS" \
    --pairs "$PAIRS" \
    --json-out "$TMP/rust.json"
else
  echo "==> 3. Skipping Rust host (rustc not found on PATH)"
fi
