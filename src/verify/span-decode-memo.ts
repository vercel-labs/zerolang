/**
 * Lazy, digest-verified per-span decode memo shared across `verifyElf`, `syscallPolicy`,
 * and `verifyProject`.
 *
 * Each entry binds `(arch.id, spanOffset, length)` to the exact SHA-256 digest of the bytes
 * decoded. Before reusing a cached `DecodeResult`, the lookup recomputes (or receives) the
 * live bytes' SHA-256 and verifies `(archId, length, sha256)` match verbatim; any mismatch
 * fails closed by re-decoding the live bytes.
 */
import { createHash } from "node:crypto";

import type { ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodeResult } from "../arch/insn.ts";

function digestSpanBytes(bytes: readonly number[]): string {
  const buf = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export type SpanDecodeMemoEntry = {
  archId: string;
  length: number;
  sha256: string;
  result: DecodeResult;
};

export type SpanDecodeMemo = {
  entries: Map<string, SpanDecodeMemoEntry>;
  hits: number;
  misses: number;
};

export type SpanDecodeOptions = {
  decodeMemo?: SpanDecodeMemo | null;
  spanOffset?: number | null;
};

export function createSpanDecodeMemo(): SpanDecodeMemo {
  return {
    entries: new Map<string, SpanDecodeMemoEntry>(),
    hits: 0,
    misses: 0,
  };
}

export function decodeSpanMemoized(
  memo: SpanDecodeMemo | null | undefined,
  arch: ArchDescriptor,
  spanOffset: number | null,
  bytes: readonly number[],
  precomputedSha256?: string,
): DecodeResult {
  if (memo === null || memo === undefined) {
    return decodeForArch(arch, bytes);
  }
  const sha256 = precomputedSha256 ?? digestSpanBytes(bytes);
  const key =
    spanOffset !== null
      ? arch.id + ":" + String(spanOffset) + ":" + String(bytes.length)
      : arch.id + ":" + sha256;
  const existing = memo.entries.get(key);
  if (
    existing !== undefined &&
    existing.archId === arch.id &&
    existing.length === bytes.length &&
    existing.sha256 === sha256
  ) {
    memo.hits += 1;
    return existing.result;
  }
  memo.misses += 1;
  const result = decodeForArch(arch, bytes);
  memo.entries.set(key, {
    archId: arch.id,
    length: bytes.length,
    sha256,
    result,
  });
  return result;
}
