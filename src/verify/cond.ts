/**
 * Unified x86-64 and AArch64 branch condition normalizer and negation helpers.
 *
 * Shared by `transfer.ts`, `transfer-ir.ts`, and `catalog/verify.ts` so every verifier
 * engine agrees on signed, unsigned, zero, and sign condition predicates across both ISAs.
 */

export type UnsignedCond = "b" | "ae" | "be" | "a" | "e" | "ne";

export type SignedAsUnsignedCond = "b" | "ae" | "be" | "a";

/** Normalizes x86-64 and AArch64 condition-code aliases to canonical short x86-64 spellings. */
export function normalizeCond(cc: string): string {
  if (cc === "e" || cc === "z" || cc === "eq") return "e";
  if (cc === "ne" || cc === "nz") return "ne";
  if (cc === "b" || cc === "c" || cc === "nae" || cc === "lo" || cc === "cc") return "b";
  if (cc === "ae" || cc === "nb" || cc === "nc" || cc === "hs" || cc === "cs") return "ae";
  if (cc === "be" || cc === "na" || cc === "ls") return "be";
  if (cc === "a" || cc === "nbe" || cc === "hi") return "a";
  if (cc === "l" || cc === "nge" || cc === "lt") return "l";
  if (cc === "ge" || cc === "nl") return "ge";
  if (cc === "le" || cc === "ng") return "le";
  if (cc === "g" || cc === "nle" || cc === "gt") return "g";
  if (cc === "s" || cc === "mi") return "s";
  if (cc === "ns" || cc === "pl") return "ns";
  if (cc === "o" || cc === "vs") return "vs";
  if (cc === "no" || cc === "vc") return "vc";
  if (cc === "p" || cc === "pe") return "p";
  if (cc === "np" || cc === "po") return "np";
  return cc;
}

/** Negates a conditional branch predicate across both x86-64 and AArch64 aliases. */
export function negateCondition(cc: string): string {
  if (cc === "e" || cc === "z" || cc === "eq") return "ne";
  if (cc === "ne" || cc === "nz") return "e";
  if (cc === "b" || cc === "c" || cc === "nae" || cc === "lo" || cc === "cc") return "ae";
  if (cc === "ae" || cc === "nb" || cc === "nc" || cc === "hs" || cc === "cs") return "b";
  if (cc === "be" || cc === "na" || cc === "ls") return "a";
  if (cc === "a" || cc === "nbe" || cc === "hi") return "be";
  if (cc === "l" || cc === "nge" || cc === "lt") return "ge";
  if (cc === "ge" || cc === "nl") return "l";
  if (cc === "le" || cc === "ng") return "g";
  if (cc === "g" || cc === "nle" || cc === "gt") return "le";
  if (cc === "s" || cc === "mi") return "ns";
  if (cc === "ns" || cc === "pl") return "s";
  if (cc === "vs") return "vc";
  if (cc === "vc") return "vs";
  if (cc === "o") return "no";
  if (cc === "no") return "o";
  if (cc === "p" || cc === "pe") return "np";
  if (cc === "np" || cc === "po") return "p";
  return cc;
}

/** Maps an unsigned or equality condition code to its canonical form, or null if signed/other. */
export function unsignedCond(cc: string): UnsignedCond | null {
  const n = normalizeCond(cc);
  if (n === "b" || n === "ae" || n === "be" || n === "a" || n === "e" || n === "ne") {
    return n;
  }
  return null;
}

/** Maps a signed comparison condition to the matching unsigned relation when operands are proven non-negative. */
export function signedCondAsUnsigned(cc: string): SignedAsUnsignedCond | null {
  const n = normalizeCond(cc);
  if (n === "l") return "b";
  if (n === "ge") return "ae";
  if (n === "le") return "be";
  if (n === "g") return "a";
  return null;
}
