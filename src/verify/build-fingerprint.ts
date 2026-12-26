/**
 * Embedded deterministic verifier build fingerprint injected by `scripts/build-zero.ts`
 * when compiling `dist/zero` (both local `pnpm run build` and release builds).
 *
 * Remains `null` in uncompiled Node development checkouts so the disk cache stays off
 * by default unless a test explicitly opts in with `ZERO_NO_CACHE=0` and an isolated
 * cache directory.
 */
export const VERIFIER_BUILD_FINGERPRINT: string | null = null;
