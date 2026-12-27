# geom/ray_heightfield@0.0.0 proof card

- Code size: 1233 bytes (adaptive raymarch + 6-step binary bisection + analytical bilinear normal, 80 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: verified on 64x64 Gaussian mountain heightfield (nadir hit, oblique hit from outside AABB, sky miss, short-buffer fail-closed).
- Benchmark vs `clang -O3` (100k rays on 64×64 heightfield, Linux x86-64): `655.43 ns/ray` vs `707.40 ns/ray` (`1.08× faster`).
