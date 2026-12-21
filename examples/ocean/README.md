# ocean

Hand-authored x86-64 Linux static `W^X` ELF64 open-ocean simulator (`16,384` bytes, zero linked libraries). It synthesizes two 256x256 JONSWAP + Phillips wave cascades with quantized 10-second periodic dispersion and in-place 2D IFFT, raymarches the choppy displaced heightfield using 32x32 conservative block height bounds, shades the water and sky (dual-exponential sun bloom, Fresnel reflection, crest subsurface scattering, Smith-GGX sun glint, multi-scale lacy foam, atmospheric haze, ACES + sRGB), and streams a lossless RGB PNG to disk.

## Install and quick start

Install `zero` from a release binary:

```sh
curl -fsSL https://zerolang.ai/install.sh | sh
```

Check the hex source, pack it into a Linux x86-64 executable, and render a 1200x1200 PNG frame (`ocean.png`):

```sh
zero lint --file examples/ocean/src/x86_64/ocean.hex
zero fmt --file examples/ocean/src/x86_64/ocean.hex --check
zero pack --file examples/ocean/src/x86_64/ocean.hex --out ocean --executable
./ocean < /dev/null
```

Run the dry-run under `zero run-elf` (default 16 MiB RSS limit):

```sh
zero run-elf --unverified --elf ./ocean --source examples/ocean/src/x86_64/ocean.hex --stdin-hex 20000000200000000000000001000000
```

`zero run-elf` verifies an image against a project before it runs it. This image is packed from
`src/x86_64/ocean.hex`, which is an image and not a project with ranges and a receipt, so there is
nothing to verify it against. The run passes `--unverified` for that reason, and its report carries
`"verified": false`.

Run the test:

```sh
zero test --scripts --dir examples/ocean
```

## Output and stdin protocol

With fewer than 16 bytes on stdin, `./ocean` writes a `1200x1200` 24-bit lossless RGB PNG at `t = 0.0 s` to `ocean.png`. With 16 or more bytes on stdin, it reads a little-endian binary header followed by an optional NUL-terminated output path:

| Offset | Type | Field | Default |
| --- | --- | --- | --- |
| `0..3` | `u32` LE | `width` | `1200` |
| `4..7` | `u32` LE | `height` | `1200` |
| `8..11` | `f32` LE | `time` (seconds, exact 10.0 s loop period) | `0.0` |
| `12..15` | `u32` LE | `flags` (bit 0: dry-run without writing, bit 1: low close-up camera, bit 2: aerial camera) | `0` |
| `16..` | UTF-8 + NUL | output path | `ocean.png` |

## Measured numbers

Measured on 1 Xeon vCPU @ 2.50 GHz (Linux x86-64, 5 repeated runs unless noted):

- Binary size: `16,384` bytes (`4,096` B read-only headers and constants + `7,847` B active x86-64/SSE2 code across `1,835` instructions + `4,441` B `0xCC` padding)
- Peak RSS: `4,608` KiB (`4.50` MiB, spread `0` KiB)
- Startup (`execve` to `mmap`): median `0.495` ms (`0.188..1.405` ms)
- Per-frame render time (`1200x1200`): median `2.22` s (`2.19..2.29` s)
- Full 10-second loop (`300` frames at `1200x1200`, 30 fps): `591.6` s total (`1.97` s/frame mean)
- Seamless loop wrap (`t = 10.0 s` vs `t = 0.0 s`): `0 / 1,440,000` differing pixels (bit-exact PNG match)
- Syscalls per full `1200x1200` frame: `82` total (`76` streaming 64 KiB `write` calls, `0.039` ms kernel time)
