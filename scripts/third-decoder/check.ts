/**
 * Runs a batch of byte strings through our decoder and the outside decoder, and
 * collects every place they disagree about something our decoder accepted.
 *
 * Only cases our decoder accepts are sent to the outside decoder: a refusal is the
 * verifier's own decision, and the outside decoder has nothing to refute.
 */
import { decodeLeaf, type DecodedInsn } from "../../src/verify/decode-x64.ts";
import { compareAgainstOutside, outsideRejected, type Disagreement } from "./compare.ts";
import { disassemble } from "./oracle.ts";

export type CheckBatch = {
  cases: number;
  accepted: number;
  refused: number;
  compared: number;
  disagreements: Disagreement[];
  oracleVersion: string;
};

export type CheckResult = { ok: true; batch: CheckBatch } | { ok: false; message: string };

type Accepted = { bytes: readonly number[]; insns: readonly DecodedInsn[] };

/** Checks one batch. Cases are compared in the order they were given. */
export function checkCases(cases: readonly (readonly number[])[]): CheckResult {
  const accepted: Accepted[] = [];
  for (const bytes of cases) {
    const decoded = decodeLeaf(bytes);
    if (decoded.ok) {
      accepted.push({ bytes, insns: decoded.insns });
    }
  }
  if (accepted.length === 0) {
    return {
      ok: true,
      batch: {
        cases: cases.length,
        accepted: 0,
        refused: cases.length,
        compared: 0,
        disagreements: [],
        oracleVersion: "",
      },
    };
  }

  const outside = disassemble(accepted.map((entry) => entry.bytes));
  if (outside.ok === false) {
    return { ok: false, message: outside.message };
  }

  const disagreements: Disagreement[] = [];
  let compared = 0;
  for (let i = 0; i < accepted.length; i++) {
    const entry = accepted[i] as Accepted;
    const theirs = outside.cases[i];
    compared++;
    if (theirs === undefined || theirs.ok === false) {
      disagreements.push(outsideRejected(entry.bytes, entry.insns));
      continue;
    }
    for (const disagreement of compareAgainstOutside(entry.bytes, entry.insns, theirs.insns)) {
      disagreements.push(disagreement);
    }
  }

  return {
    ok: true,
    batch: {
      cases: cases.length,
      accepted: accepted.length,
      refused: cases.length - accepted.length,
      compared,
      disagreements,
      oracleVersion: outside.version,
    },
  };
}
