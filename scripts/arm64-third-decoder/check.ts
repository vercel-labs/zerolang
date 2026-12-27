/**
 * Shared batch runner comparing `decodeArm64Leaf` + `crossCheckArm64` against `llvm-mc`.
 */
import { toHex } from "../../src/verify/bytes.ts";
import { crossCheckArm64 } from "../../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf, type DecodedInsn } from "../../src/verify/decode-arm64.ts";
import {
  arm64OutsideRejected,
  compareAgainstArm64Outside,
  type Arm64Disagreement,
} from "./compare.ts";
import { disassembleArm64, type Arm64OutsideCase } from "./oracle.ts";

export type Arm64CheckSummary =
  | {
      ok: true;
      version: string;
      total: number;
      accepted: number;
      refused: number;
      disagreements: Arm64Disagreement[];
      internalDisagreements: string[];
    }
  | { ok: false; message: string };

export function checkArm64Cases(samples: readonly (readonly number[])[]): Arm64CheckSummary {
  const acceptedIndices: number[] = [];
  const acceptedBytes: (readonly number[])[] = [];
  const acceptedInsns: DecodedInsn[][] = [];
  const internalDisagreements: string[] = [];

  for (let i = 0; i < samples.length; i++) {
    const bytes = samples[i] as readonly number[];
    const dec = decodeArm64Leaf(bytes);
    if (dec.ok === false) continue;
    acceptedIndices.push(i);
    acceptedBytes.push(bytes);
    acceptedInsns.push(dec.insns);
    const cc = crossCheckArm64(bytes, dec.insns);
    if (cc.ok === false) {
      internalDisagreements.push(`${toHex(bytes)}: ${cc.code}: ${cc.message}`);
    }
  }

  const batch = disassembleArm64(acceptedBytes);
  if (batch.ok === false) return batch;

  const disagreements: Arm64Disagreement[] = [];
  for (let i = 0; i < acceptedBytes.length; i++) {
    const bytes = acceptedBytes[i] as readonly number[];
    const ours = acceptedInsns[i] as DecodedInsn[];
    const outside = batch.cases[i] as Arm64OutsideCase;
    if (outside.ok === false) {
      disagreements.push(arm64OutsideRejected(bytes, ours, outside.offset, outside.reason));
      continue;
    }
    const diffs = compareAgainstArm64Outside(bytes, ours, outside.insns);
    for (let j = 0; j < diffs.length; j++) {
      disagreements.push(diffs[j] as Arm64Disagreement);
    }
  }

  return {
    ok: true,
    version: batch.version,
    total: samples.length,
    accepted: acceptedIndices.length,
    refused: samples.length - acceptedIndices.length,
    disagreements,
    internalDisagreements,
  };
}
