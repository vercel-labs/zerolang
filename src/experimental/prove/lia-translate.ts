/**
 * Pure S-expression AST simplification and bit-precise `QF_AUFBV -> QF_AUFLIA`
 * lowering for Speed step 2.
 *
 * Every output of this module MUST pass the independent Gate 0 verifiers
 * (`checkConcatExtractSimplification` and `checkBvToAufliaTranslation` in
 * `reduction-check.ts`) before any solver accepts an `unsat` result from it.
 */
import {
  checkBvToAufliaTranslation,
  checkConcatExtractSimplification,
  parseSmtScript,
  sexprKey,
  type SExpr,
} from "./reduction-check.ts";

const STD_WIDTHS = [8, 16, 32, 64, 65] as const;
const MAX_LIA_OUTPUT_CHARS = 2_000_000;
const MAX_LIA_NODES = 200_000;

/**
 * Supported bit-vector widths for bit-precise modular integer lowering (`QF_AUFBV -> QF_AUFLIA`).
 *
 * Precedent: exact `bv2nat` / `Z / 2^w Z` modular integer translation (SMT-LIB2 FixedSizeBitVectors
 * theory, Z3 `bv2int`, CVC5 `--solve-bv-as-int`, and Boogie's bit-precise integer encoding) applies
 * identically to 8/16/32/64-bit machine words and 65-bit carry/overflow-free bounds (`u65`). Every
 * lowered script is independently checked by Gate 0's `checkBvToAufliaTranslation`.
 */
function isStdWidth(w: number): boolean {
  return w === 8 || w === 16 || w === 32 || w === 64 || w === 65;
}

function parseBvWidthRange(sortKey: string, start: number, end: number): number | null {
  const len = end - start;
  // Minimum "(_ BitVec 1)" is 12 chars.
  if (len < 12 || len > 14) return null;
  if (!sortKey.startsWith("(_ BitVec ", start) || sortKey.charCodeAt(end - 1) !== 0x29) return null;
  let w = 0;
  let digits = 0;
  for (let i = start + 10; i < end - 1; i++) {
    const ch = sortKey.charCodeAt(i);
    if (ch < 0x30 || ch > 0x39) return null;
    w = w * 10 + (ch - 0x30);
    digits += 1;
  }
  return digits > 0 && w >= 1 && w <= 65 ? w : null;
}

function parseBvWidthKey(sortKey: string): number | null {
  return parseBvWidthRange(sortKey, 0, sortKey.length);
}

function parseArrayBvSort(sortKey: string): { idxW: number; elemW: number } | null {
  if (!sortKey.startsWith("(Array ") || !sortKey.endsWith(")")) return null;
  const split = sortKey.indexOf(") (", 7);
  if (split < 0) return null;
  const idxW = parseBvWidthRange(sortKey, 7, split + 1);
  const elemW = parseBvWidthRange(sortKey, split + 2, sortKey.length - 1);
  if (idxW === null || elemW === null) return null;
  return { idxW, elemW };
}

/**
 * Pure decimal string conversion for unsigned binary/hex bit-vector literals (up to 64 bits),
 * avoiding BigInt so `scriptc --strict` compiles 100% statically.
 */
export function unsignedDigitsToDecimal(digits: string, base: number): string | null {
  if (digits.length === 0) return null;
  const dec: number[] = [0];
  for (let i = 0; i < digits.length; i++) {
    const ch = digits.charCodeAt(i);
    let d = -1;
    if (ch >= 0x30 && ch <= 0x39) d = ch - 0x30;
    else if (ch >= 0x61 && ch <= 0x66) d = 10 + (ch - 0x61);
    else if (ch >= 0x41 && ch <= 0x46) d = 10 + (ch - 0x41);
    if (d < 0 || d >= base) return null;
    let carry = d;
    for (let j = 0; j < dec.length; j++) {
      const v = (dec[j] as number) * base + carry;
      dec[j] = v % 10;
      carry = Math.floor(v / 10);
    }
    while (carry > 0) {
      dec.push(carry % 10);
      carry = Math.floor(carry / 10);
    }
  }
  let out = "";
  for (let j = dec.length - 1; j >= 0; j--) out += String(dec[j] as number);
  return out;
}

/** Computes `2^exp` as an exact decimal string for `0 <= exp <= 65`. */
export function pow2Decimal(exp: number): string {
  const dec: number[] = [1];
  for (let k = 0; k < exp; k++) {
    let carry = 0;
    for (let j = 0; j < dec.length; j++) {
      const v = (dec[j] as number) * 2 + carry;
      dec[j] = v % 10;
      carry = Math.floor(v / 10);
    }
    if (carry > 0) dec.push(carry);
  }
  let out = "";
  for (let j = dec.length - 1; j >= 0; j--) out += String(dec[j] as number);
  return out;
}

type BvLitBits = {
  width: number;
  /** Exact binary string of length `width`, MSB first (`"0"` / `"1"`). */
  bits: string;
};

/** Parses `#x...` or `#b...` into exact width + MSB-first binary string. */
export function parseBvLiteralBits(tok: string): BvLitBits | null {
  if (tok.startsWith("#x")) {
    const hexLen = tok.length - 2;
    if (hexLen <= 0 || hexLen > 16) return null;
    let bits = "";
    for (let i = 2; i < tok.length; i++) {
      const ch = tok.charCodeAt(i);
      let nibble = -1;
      if (ch >= 0x30 && ch <= 0x39) nibble = ch - 0x30;
      else if (ch >= 0x61 && ch <= 0x66) nibble = 10 + (ch - 0x61);
      else if (ch >= 0x41 && ch <= 0x46) nibble = 10 + (ch - 0x41);
      if (nibble < 0) return null;
      bits +=
        ((nibble >> 3) & 1 ? "1" : "0") +
        ((nibble >> 2) & 1 ? "1" : "0") +
        ((nibble >> 1) & 1 ? "1" : "0") +
        (nibble & 1 ? "1" : "0");
    }
    return { width: hexLen * 4, bits };
  }
  if (tok.startsWith("#b")) {
    const binLen = tok.length - 2;
    if (binLen <= 0 || binLen > 65) return null;
    for (let i = 2; i < tok.length; i++) {
      const c = tok.charCodeAt(i);
      if (c !== 0x30 && c !== 0x31) return null;
    }
    return { width: binLen, bits: tok.slice(2) };
  }
  return null;
}

/**
 * Converts a non-negative decimal integer string into an exact MSB-first binary string of
 * `width` bits, returning `null` if the value is `>= 2^width`. Zero `BigInt` for `scriptc --strict`.
 */
function decimalToBvBits(nStr: string, width: number): string | null {
  if (nStr.length === 0 || width <= 0 || width > 65) return null;
  const digits: number[] = [];
  for (let i = 0; i < nStr.length; i++) {
    const d = nStr.charCodeAt(i) - 0x30;
    if (d < 0 || d > 9) return null;
    digits.push(d);
  }
  const bits: string[] = [];
  for (let b = 0; b < width; b++) {
    let rem = 0;
    let nonZero = false;
    for (let i = 0; i < digits.length; i++) {
      const cur = rem * 10 + (digits[i] as number);
      const q = Math.floor(cur / 2);
      rem = cur % 2;
      digits[i] = q;
      if (q !== 0) nonZero = true;
    }
    bits.push(rem === 1 ? "1" : "0");
    if (!nonZero) {
      for (let z = b + 1; z < width; z++) bits.push("0");
      break;
    }
  }
  for (let i = 0; i < digits.length; i++) {
    if ((digits[i] as number) !== 0) return null;
  }
  bits.reverse();
  return bits.join("");
}

/**
 * Parses an SMT-LIB2 indexed bit-vector numeral `(_ bv<N> <W>)` with `1 <= W <= 65`
 * and exact decimal bounds check `0 <= N < 2^W`.
 */
function parseIndexedBvLiteral(bvTok: string, widthTok: string): { width: number; dec: string; bits: string } | null {
  if (!bvTok.startsWith("bv")) return null;
  const nStr = bvTok.slice(2);
  if (!/^(?:0|[1-9][0-9]*)$/.test(nStr)) return null;
  if (!/^[1-9][0-9]*$/.test(widthTok)) return null;
  const w = Number(widthTok);
  if (!Number.isSafeInteger(w) || w < 1 || w > 65) return null;
  const bits = decimalToBvBits(nStr, w);
  if (bits === null) return null;
  return { width: w, dec: nStr, bits };
}

function parseBvLiteralExprBits(node: SExpr): BvLitBits | null {
  if (node.kind === "atom") return parseBvLiteralBits(node.text);
  if (
    node.items.length === 3 &&
    node.items[0]?.kind === "atom" &&
    node.items[0].text === "_" &&
    node.items[1]?.kind === "atom" &&
    node.items[2]?.kind === "atom"
  ) {
    const idx = parseIndexedBvLiteral(node.items[1].text, node.items[2].text);
    return idx !== null ? { width: idx.width, bits: idx.bits } : null;
  }
  return null;
}

/** Formats an MSB-first binary string of width divisible by 4 as `#x...`, else `#b...`. */
export function formatBvBitsLiteral(bits: string): string {
  if (bits.length % 4 === 0) {
    let hex = "#x";
    const HEX = "0123456789abcdef";
    for (let i = 0; i < bits.length; i += 4) {
      const v =
        (bits.charCodeAt(i) === 0x31 ? 8 : 0) +
        (bits.charCodeAt(i + 1) === 0x31 ? 4 : 0) +
        (bits.charCodeAt(i + 2) === 0x31 ? 2 : 0) +
        (bits.charCodeAt(i + 3) === 0x31 ? 1 : 0);
      hex += HEX.charAt(v);
    }
    return hex;
  }
  return "#b" + bits;
}

/**
 * If `bits` equals `2^k - 1` (i.e. `0*1^k` with `1 <= k < width`), returns `k`; else `null`.
 */
export function matchPow2MaskWidth(bits: string): number | null {
  let firstOne = -1;
  for (let i = 0; i < bits.length; i++) {
    if (bits.charCodeAt(i) === 0x31) {
      firstOne = i;
      break;
    }
  }
  if (firstOne < 0) return null;
  for (let i = firstOne; i < bits.length; i++) {
    if (bits.charCodeAt(i) !== 0x31) return null;
  }
  const k = bits.length - firstOne;
  if (k <= 0 || k >= bits.length) return null;
  return k;
}

/**
 * If `bits` is an exact power-of-2 alignment mask `~(2^k - 1)` (`1^(width-k) 0^k`, `1 <= k < width`),
 * returns `k`; otherwise `null`. For unsigned `x in [0, 2^width)`, `bvand(x, ~(2^k - 1)) = 2^k * div(x, 2^k)`.
 */
function matchPow2AlignMaskWidth(bits: string): number | null {
  let seenZero = false;
  let zeros = 0;
  for (let i = 0; i < bits.length; i++) {
    const ch = bits.charCodeAt(i);
    if (ch === 0x31) {
      if (seenZero) return null;
    } else if (ch === 0x30) {
      seenZero = true;
      zeros += 1;
    } else {
      return null;
    }
  }
  if (zeros <= 0 || zeros >= bits.length) return null;
  return zeros;
}

/** Returns exact unsigned small integer if `bits` represents an integer in `[0, maxVal]`, else `null`. */
export function parseSmallUnsignedBits(bits: string, maxVal: number): number | null {
  let acc = 0;
  for (let i = 0; i < bits.length; i++) {
    acc = acc * 2 + (bits.charCodeAt(i) === 0x31 ? 1 : 0);
    if (acc > maxVal) return null;
  }
  return acc;
}

// ============================================================================
// Pass 1: Equisatisfiable byte-concat extract elimination & literal bvand fold
// ============================================================================

function isByteMemExpr(node: SExpr, byteMemNames: Set<string>): boolean {
  if (node.kind === "atom") return byteMemNames.has(node.text);
  if (node.items.length === 4 && node.items[0]?.kind === "atom" && node.items[0].text === "store") {
    return isByteMemExpr(node.items[1] as SExpr, byteMemNames);
  }
  if (node.items.length === 4 && node.items[0]?.kind === "atom" && node.items[0].text === "ite") {
    return (
      isByteMemExpr(node.items[2] as SExpr, byteMemNames) &&
      isByteMemExpr(node.items[3] as SExpr, byteMemNames)
    );
  }
  return false;
}

function flattenByteConcat(
  node: SExpr,
  byteVarNames: Set<string>,
  byteMemNames: Set<string>,
): SExpr[] | null {
  if (
    node.kind === "list" &&
    node.items.length === 3 &&
    node.items[0]?.kind === "atom" &&
    node.items[0].text === "concat"
  ) {
    const hi = flattenByteConcat(node.items[1] as SExpr, byteVarNames, byteMemNames);
    const lo = flattenByteConcat(node.items[2] as SExpr, byteVarNames, byteMemNames);
    if (hi === null || lo === null) return null;
    const merged: SExpr[] = [];
    for (let i = 0; i < lo.length; i++) merged.push(lo[i] as SExpr);
    for (let i = 0; i < hi.length; i++) merged.push(hi[i] as SExpr);
    return merged;
  }
  if (node.kind === "atom") {
    if (byteVarNames.has(node.text)) return [node];
    const lit = parseBvLiteralBits(node.text);
    if (lit !== null && lit.width === 8) return [node];
    return null;
  }
  if (
    node.items.length === 3 &&
    node.items[0]?.kind === "atom" &&
    node.items[0].text === "select" &&
    isByteMemExpr(node.items[1] as SExpr, byteMemNames)
  ) {
    return [node];
  }
  return null;
}

function exprHasAnyBoundSymbol(node: SExpr, bound: Set<string>): boolean {
  if (bound.size === 0) return false;
  if (node.kind === "atom") return bound.has(node.text);
  for (let i = 0; i < node.items.length; i++) {
    if (exprHasAnyBoundSymbol(node.items[i] as SExpr, bound)) return true;
  }
  return false;
}

function isAllZeroBvAtom(node: SExpr | undefined, expectedWidth: number): boolean {
  if (node === undefined || node.kind !== "atom") return false;
  const lit = parseBvLiteralBits(node.text);
  if (lit === null || lit.width !== expectedWidth) return false;
  for (let i = 0; i < lit.bits.length; i++) {
    if (lit.bits.charCodeAt(i) !== 0x30) return false;
  }
  return true;
}

function rewriteExprConcatAndFold(
  node: SExpr,
  concatBytesByVar: Map<string, SExpr[]>,
  bound: Set<string>,
  concatSubPairsByVar?: Map<string, { lhs: SExpr[]; rhs: SExpr[]; width: number }>,
): SExpr {
  if (node.kind === "atom") return node;
  const items = node.items;
  if (items.length === 0) return node;
  const head = items[0] as SExpr;

  if (head.kind === "atom" && head.text === "let" && items.length === 3 && items[1]?.kind === "list") {
    const nextBound = new Set<string>(bound);
    const outBindings: SExpr[] = [];
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (b.kind === "list" && b.items.length === 2 && b.items[0]?.kind === "atom") {
        const rwVal = rewriteExprConcatAndFold(b.items[1] as SExpr, concatBytesByVar, bound, concatSubPairsByVar);
        outBindings.push({ kind: "list", items: [b.items[0], rwVal] });
        nextBound.add(b.items[0].text);
      } else {
        outBindings.push(b);
      }
    }
    const rwBody = rewriteExprConcatAndFold(items[2] as SExpr, concatBytesByVar, nextBound, concatSubPairsByVar);
    return { kind: "list", items: [head, { kind: "list", items: outBindings }, rwBody] };
  }
  if (
    head.kind === "atom" &&
    (head.text === "forall" || head.text === "exists") &&
    items.length === 3 &&
    items[1]?.kind === "list"
  ) {
    const nextBound = new Set<string>(bound);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (v.kind === "list" && v.items.length === 2 && v.items[0]?.kind === "atom") {
        nextBound.add(v.items[0].text);
      }
    }
    const rwBody = rewriteExprConcatAndFold(items[2] as SExpr, concatBytesByVar, nextBound, concatSubPairsByVar);
    return { kind: "list", items: [head, items[1], rwBody] };
  }

  if (
    items.length === 2 &&
    head.kind === "list" &&
    head.items.length === 4 &&
    head.items[0]?.kind === "atom" &&
    head.items[0].text === "_" &&
    head.items[1]?.kind === "atom" &&
    head.items[1].text === "extract" &&
    head.items[2]?.kind === "atom" &&
    head.items[3]?.kind === "atom" &&
    items[1]?.kind === "atom" &&
    !bound.has(items[1].text)
  ) {
    const bytes = concatBytesByVar.get(items[1].text);
    if (bytes !== undefined && /^[0-9]+$/.test(head.items[2].text) && /^[0-9]+$/.test(head.items[3].text)) {
      const hi = Number(head.items[2].text);
      const lo = Number(head.items[3].text);
      if (lo % 8 === 0 && hi === lo + 7) {
        const idx = lo / 8;
        if (idx >= 0 && idx < bytes.length) {
          const byteExpr = bytes[idx] as SExpr;
          if (!exprHasAnyBoundSymbol(byteExpr, bound)) {
            return rewriteExprConcatAndFold(byteExpr, concatBytesByVar, bound, concatSubPairsByVar);
          }
        }
      }
    }
  }

  if (
    head.kind === "atom" &&
    head.text === "=" &&
    items.length === 3 &&
    items[1]?.kind === "atom" &&
    items[2]?.kind === "atom"
  ) {
    // 1. (= t_sub #x0...0) where (= t_sub (bvsub concatA concatB)) -> (and (= a_i b_i) ...)
    if (concatSubPairsByVar !== undefined) {
      let pair: { lhs: SExpr[]; rhs: SExpr[]; width: number } | undefined = undefined;
      if (!bound.has(items[1].text)) {
        const p1 = concatSubPairsByVar.get(items[1].text);
        if (p1 !== undefined && isAllZeroBvAtom(items[2], p1.width)) pair = p1;
      }
      if (pair === undefined && !bound.has(items[2].text)) {
        const p2 = concatSubPairsByVar.get(items[2].text);
        if (p2 !== undefined && isAllZeroBvAtom(items[1], p2.width)) pair = p2;
      }
      if (pair !== undefined) {
        let safe = true;
        for (let i = 0; i < pair.lhs.length; i++) {
          if (exprHasAnyBoundSymbol(pair.lhs[i] as SExpr, bound) || exprHasAnyBoundSymbol(pair.rhs[i] as SExpr, bound)) {
            safe = false;
            break;
          }
        }
        if (safe) {
          const conjItems: SExpr[] = [{ kind: "atom", text: "and" }];
          for (let i = 0; i < pair.lhs.length; i++) {
            const lhsB = rewriteExprConcatAndFold(pair.lhs[i] as SExpr, concatBytesByVar, bound, concatSubPairsByVar);
            const rhsB = rewriteExprConcatAndFold(pair.rhs[i] as SExpr, concatBytesByVar, bound, concatSubPairsByVar);
            conjItems.push({ kind: "list", items: [{ kind: "atom", text: "=" }, lhsB, rhsB] });
          }
          return { kind: "list", items: conjItems };
        }
      }
    }
    // 2. (= v1 v2) where both v1 and v2 are equal-width byte-concats -> (and (= b1_i b2_i) ...)
    if (!bound.has(items[1].text) && !bound.has(items[2].text)) {
      const b1 = concatBytesByVar.get(items[1].text);
      const b2 = concatBytesByVar.get(items[2].text);
      if (b1 !== undefined && b2 !== undefined && b1.length === b2.length && b1.length >= 2) {
        let safe = true;
        for (let i = 0; i < b1.length; i++) {
          if (exprHasAnyBoundSymbol(b1[i] as SExpr, bound) || exprHasAnyBoundSymbol(b2[i] as SExpr, bound)) {
            safe = false;
            break;
          }
        }
        if (safe) {
          const conjItems: SExpr[] = [{ kind: "atom", text: "and" }];
          for (let i = 0; i < b1.length; i++) {
            const lhsB = rewriteExprConcatAndFold(b1[i] as SExpr, concatBytesByVar, bound, concatSubPairsByVar);
            const rhsB = rewriteExprConcatAndFold(b2[i] as SExpr, concatBytesByVar, bound, concatSubPairsByVar);
            conjItems.push({ kind: "list", items: [{ kind: "atom", text: "=" }, lhsB, rhsB] });
          }
          return { kind: "list", items: conjItems };
        }
      }
    }
  }

  if (
    head.kind === "atom" &&
    head.text === "bvand" &&
    items.length === 3 &&
    items[1]?.kind === "atom" &&
    items[2]?.kind === "atom"
  ) {
    const l1 = parseBvLiteralBits(items[1].text);
    const l2 = parseBvLiteralBits(items[2].text);
    if (l1 !== null && l2 !== null && l1.width === l2.width) {
      let res = "";
      for (let i = 0; i < l1.width; i++) {
        res += l1.bits.charCodeAt(i) === 0x31 && l2.bits.charCodeAt(i) === 0x31 ? "1" : "0";
      }
      return { kind: "atom", text: formatBvBitsLiteral(res) };
    }
  }

  const outItems: SExpr[] = [];
  for (let i = 0; i < items.length; i++) {
    outItems.push(rewriteExprConcatAndFold(items[i] as SExpr, concatBytesByVar, bound, concatSubPairsByVar));
  }
  return { kind: "list", items: outItems };
}

function exprReferencesSymbol(node: SExpr, name: string): boolean {
  if (node.kind === "atom") return node.text === name;
  for (let i = 0; i < node.items.length; i++) {
    if (exprReferencesSymbol(node.items[i] as SExpr, name)) return true;
  }
  return false;
}

/**
 * Eliminates dead byte-concatenation temporaries (`(= t_k (concat b7 ... b0))`) whose only
 * uses are aligned byte extracts (`((_ extract 8i+7 8i) t_k)`), and folds literal
 * `(bvand #x... #x...)` constants.
 *
 * Preserves exact equisatisfiability; verified independently by `checkConcatExtractSimplification`.
 */
export function simplifyBvConcatExtracts(bvSmt2: string): string {
  const parsed = parseSmtScript(bvSmt2);
  if (!parsed.ok) return bvSmt2;

  const byteVars = new Set<string>();
  const byteMems = new Set<string>();
  const bvConstWidths = new Map<string, number>();
  const concatBytesByVar = new Map<string, SExpr[]>();
  const concatSubPairsByVar = new Map<string, { lhs: SExpr[]; rhs: SExpr[]; width: number }>();
  const defAssertIdxByVar = new Map<string, number>();
  const defAssertIndices = new Set<number>();

  const resolveConcatBytes = (expr: SExpr, expectedWidth: number): SExpr[] | null => {
    if (expr.kind === "atom") {
      const b = concatBytesByVar.get(expr.text);
      return b !== undefined && b.length * 8 === expectedWidth ? b : null;
    }
    const flat = flattenByteConcat(expr, byteVars, byteMems);
    return flat !== null && flat.length >= 2 && flat.length * 8 === expectedWidth ? flat : null;
  };

  for (let i = 0; i < parsed.forms.length; i++) {
    const f = parsed.forms[i] as SExpr;
    if (f.kind !== "list" || f.items.length === 0 || f.items[0]?.kind !== "atom") continue;
    const cmd = f.items[0].text;
    if (cmd === "declare-const" && f.items.length === 3 && f.items[1]?.kind === "atom") {
      const name = f.items[1].text;
      const sortKey = sexprKey(f.items[2] as SExpr);
      const w = parseBvWidthKey(sortKey);
      if (w !== null) {
        bvConstWidths.set(name, w);
        if (w === 8) byteVars.add(name);
      } else {
        const arr = parseArrayBvSort(sortKey);
        if (arr !== null && arr.elemW === 8) byteMems.add(name);
      }
      continue;
    }
    if (cmd === "assert" && f.items.length === 2) {
      const body = f.items[1] as SExpr;
      if (
        body.kind === "list" &&
        body.items.length === 3 &&
        body.items[0]?.kind === "atom" &&
        body.items[0].text === "=" &&
        body.items[1]?.kind === "atom"
      ) {
        const lhsName = body.items[1].text;
        const w = bvConstWidths.get(lhsName);
        if (w !== undefined && !concatBytesByVar.has(lhsName)) {
          const bytes = flattenByteConcat(body.items[2] as SExpr, byteVars, byteMems);
          if (bytes !== null && bytes.length >= 2 && bytes.length * 8 === w) {
            let selfRef = false;
            for (let b = 0; b < bytes.length; b++) {
              if (exprReferencesSymbol(bytes[b] as SExpr, lhsName)) {
                selfRef = true;
                break;
              }
            }
            if (!selfRef) {
              concatBytesByVar.set(lhsName, bytes);
              defAssertIdxByVar.set(lhsName, i);
              defAssertIndices.add(i);
            }
          } else if (
            !concatSubPairsByVar.has(lhsName) &&
            body.items[2]?.kind === "list" &&
            body.items[2].items.length === 3 &&
            body.items[2].items[0]?.kind === "atom" &&
            body.items[2].items[0].text === "bvsub"
          ) {
            const bLhs = resolveConcatBytes(body.items[2].items[1] as SExpr, w);
            const bRhs = resolveConcatBytes(body.items[2].items[2] as SExpr, w);
            if (bLhs !== null && bRhs !== null && bLhs.length === bRhs.length) {
              let selfRef = false;
              for (let b = 0; b < bLhs.length; b++) {
                if (exprReferencesSymbol(bLhs[b] as SExpr, lhsName) || exprReferencesSymbol(bRhs[b] as SExpr, lhsName)) {
                  selfRef = true;
                  break;
                }
              }
              if (!selfRef) {
                concatSubPairsByVar.set(lhsName, { lhs: bLhs, rhs: bRhs, width: w });
                defAssertIdxByVar.set(lhsName, i);
                defAssertIndices.add(i);
              }
            }
          }
        }
      }
    }
  }

  const emptyBound = new Set<string>();
  const rewritten: SExpr[] = [];
  let changed = false;
  for (let i = 0; i < parsed.forms.length; i++) {
    const f = parsed.forms[i] as SExpr;
    if (f.kind === "list" && f.items.length === 2 && f.items[0]?.kind === "atom" && f.items[0].text === "assert") {
      if (defAssertIndices.has(i)) {
        rewritten.push(f);
      } else {
        const rwBody = rewriteExprConcatAndFold(f.items[1] as SExpr, concatBytesByVar, emptyBound, concatSubPairsByVar);
        const nf: SExpr = { kind: "list", items: [f.items[0], rwBody] };
        if (sexprKey(nf) !== sexprKey(f)) changed = true;
        rewritten.push(nf);
      }
    } else {
      rewritten.push(f);
    }
  }

  const deadVars = new Set<string>();
  const deadAssertIndices = new Set<number>();
  for (const [name, dIdx] of defAssertIdxByVar) {
    let used = false;
    for (let i = 0; i < rewritten.length; i++) {
      if (i === dIdx) continue;
      const f = rewritten[i] as SExpr;
      if (
        f.kind === "list" &&
        f.items.length === 3 &&
        f.items[0]?.kind === "atom" &&
        f.items[0].text === "declare-const" &&
        f.items[1]?.kind === "atom" &&
        f.items[1].text === name
      ) {
        continue;
      }
      if (exprReferencesSymbol(f, name)) {
        used = true;
        break;
      }
    }
    if (!used) {
      deadVars.add(name);
      deadAssertIndices.add(dIdx);
      changed = true;
    }
  }

  // Iteratively prune dead acyclic conservative definitions `(= sym rhs)` (e.g. unused
  // `cf`/`sf`/`of` flag temps emitted by `x64-ir-v1` with `zero_extend 1` / `extract 64 64`).
  const declaredConsts = new Set<string>();
  const defCandidates: { name: string; assertIdx: number }[] = [];
  for (let i = 0; i < rewritten.length; i++) {
    if (deadAssertIndices.has(i)) continue;
    const f = rewritten[i] as SExpr;
    if (f.kind !== "list" || f.items.length === 0 || f.items[0]?.kind !== "atom") continue;
    const cmd = f.items[0].text;
    if (cmd === "declare-const" && f.items.length === 3 && f.items[1]?.kind === "atom") {
      if (!deadVars.has(f.items[1].text)) declaredConsts.add(f.items[1].text);
    } else if (cmd === "assert" && f.items.length === 2) {
      const body = f.items[1] as SExpr;
      if (
        body.kind === "list" &&
        body.items.length === 3 &&
        body.items[0]?.kind === "atom" &&
        body.items[0].text === "=" &&
        body.items[1]?.kind === "atom"
      ) {
        const lhs = body.items[1].text;
        if (declaredConsts.has(lhs) && !exprReferencesSymbol(body.items[2] as SExpr, lhs)) {
          defCandidates.push({ name: lhs, assertIdx: i });
        }
      }
    }
  }

  let prunedAny = true;
  while (prunedAny) {
    prunedAny = false;
    for (let c = 0; c < defCandidates.length; c++) {
      const cand = defCandidates[c] as { name: string; assertIdx: number };
      if (deadVars.has(cand.name) || deadAssertIndices.has(cand.assertIdx)) continue;
      let used = false;
      for (let i = 0; i < rewritten.length; i++) {
        if (i === cand.assertIdx || deadAssertIndices.has(i)) continue;
        const f = rewritten[i] as SExpr;
        if (
          f.kind === "list" &&
          f.items.length === 3 &&
          f.items[0]?.kind === "atom" &&
          f.items[0].text === "declare-const" &&
          f.items[1]?.kind === "atom" &&
          f.items[1].text === cand.name
        ) {
          continue;
        }
        if (exprReferencesSymbol(f, cand.name)) {
          used = true;
          break;
        }
      }
      if (!used) {
        deadVars.add(cand.name);
        deadAssertIndices.add(cand.assertIdx);
        changed = true;
        prunedAny = true;
      }
    }
  }

  if (!changed) return bvSmt2;

  const outLines: string[] = [];
  for (let i = 0; i < rewritten.length; i++) {
    if (deadAssertIndices.has(i)) continue;
    const f = rewritten[i] as SExpr;
    if (
      f.kind === "list" &&
      f.items.length === 3 &&
      f.items[0]?.kind === "atom" &&
      f.items[0].text === "declare-const" &&
      f.items[1]?.kind === "atom" &&
      deadVars.has(f.items[1].text)
    ) {
      continue;
    }
    outLines.push(sexprKey(f));
  }
  return outLines.join("\n");
}

// ============================================================================
// Pass 2: Bit-precise QF_AUFBV -> QF_AUFLIA lowering
// ============================================================================

const RESERVED_HELPERS = new Set<string>([
  "M8",
  "uadd8",
  "usub8",
  "M16",
  "uadd16",
  "usub16",
  "M32",
  "uadd32",
  "usub32",
  "M64",
  "uadd64",
  "usub64",
  "M65",
  "uadd65",
  "usub65",
  "bvor1",
]);

function mapBvSortKey(sortKey: string): string | null {
  if (sortKey === "Bool") return "Bool";
  const w = parseBvWidthKey(sortKey);
  if (w !== null) return isStdWidth(w) ? "Int" : null;
  const arr = parseArrayBvSort(sortKey);
  if (arr !== null && isStdWidth(arr.idxW) && isStdWidth(arr.elemW)) return "(Array Int Int)";
  return null;
}

type DeclSig = { paramSorts: string[]; retSort: string };

/**
 * Lowers a quantifier-free bit-vector SMT-LIB2 script (`QF_AUFBV`/`QF_ABV`/`QF_UFBV`/`QF_BV`)
 * to bit-precise `QF_AUFLIA` using exact mod-2^w arithmetic (`uadd65`/`usub65`, `uadd64`/`usub64`,
 * `uadd32`/`usub32`, `uadd16`/`usub16`, `uadd8`/`usub8`), exact unsigned `zero_extend`, low-bit
 * `extract`, power-of-2-mask `bvand`, constant-shift `bvshl`, constant-multiplier `bvmul`, and
 * low-bit-1 `bvor`.
 *
 * Returns `null` if any unsupported operator, sort, quantifier, or symbol collision appears.
 */
export function tryLowerQfBvToQfAuflia(bvSmt2: string): string | null {
  if (bvSmt2.length > MAX_LIA_OUTPUT_CHARS) return null;
  const parsed = parseSmtScript(bvSmt2);
  if (!parsed.ok) return null;

  const decls = new Map<string, DeclSig>();
  const usedWidths = new Set<number>();
  const usedUadd = new Set<number>();
  const usedUsub = new Set<number>();
  let usedBvor1 = false;
  let visitedNodes = 0;
  let totalOutputChars = 0;
  const declLines: string[] = [];
  const assertLines: string[] = [];
  const rangeAssertSet = new Set<string>();
  const ufBounds = new Map<string, number>();

  function needWidth(w: number): void {
    usedWidths.add(w);
  }

  function chargeOutput(textLen: number): boolean {
    totalOutputChars += textLen;
    return totalOutputChars <= MAX_LIA_OUTPUT_CHARS;
  }

  function translateExpr(node: SExpr, locals: Map<string, string>): { sort: string; text: string } | null {
    visitedNodes += 1;
    if (visitedNodes > MAX_LIA_NODES) return null;
    if (node.kind === "atom") {
      const t = node.text;
      if (t === "true" || t === "false") return { sort: "Bool", text: t };
      const lit = parseBvLiteralBits(t);
      if (lit !== null) {
        if (!isStdWidth(lit.width)) return null;
        const dec = unsignedDigitsToDecimal(lit.bits, 2);
        if (dec === null) return null;
        return { sort: `(_ BitVec ${String(lit.width)})`, text: dec };
      }
      const loc = locals.get(t);
      if (loc !== undefined) return { sort: loc, text: t };
      const sig = decls.get(t);
      if (sig !== undefined && sig.paramSorts.length === 0) {
        return { sort: sig.retSort, text: t };
      }
      return null;
    }

    const items = node.items;
    if (items.length === 0) return null;
    const head = items[0] as SExpr;

    if (head.kind === "list" && head.items.length >= 3 && head.items[0]?.kind === "atom" && head.items[0].text === "_") {
      const idxOp = head.items[1]?.kind === "atom" ? head.items[1].text : "";
      if (idxOp === "zero_extend" && head.items.length === 3 && items.length === 2 && head.items[2]?.kind === "atom") {
        if (!/^[0-9]+$/.test(head.items[2].text)) return null;
        const k = Number(head.items[2].text);
        const a = translateExpr(items[1] as SExpr, locals);
        if (a === null) return null;
        const inW = parseBvWidthKey(a.sort);
        if (inW === null || !isStdWidth(inW) || !isStdWidth(inW + k)) return null;
        return { sort: `(_ BitVec ${String(inW + k)})`, text: a.text };
      }
      if (
        idxOp === "extract" &&
        head.items.length === 4 &&
        items.length === 2 &&
        head.items[2]?.kind === "atom" &&
        head.items[3]?.kind === "atom" &&
        /^[0-9]+$/.test(head.items[2].text) &&
        /^[0-9]+$/.test(head.items[3].text)
      ) {
        const hi = Number(head.items[2].text);
        const lo = Number(head.items[3].text);
        if (lo > hi) return null;
        const outW = hi - lo + 1;
        const a = translateExpr(items[1] as SExpr, locals);
        if (a === null) return null;
        const inW = parseBvWidthKey(a.sort);
        if (inW === null || !isStdWidth(inW) || !isStdWidth(outW) || hi >= inW) return null;
        if (lo === 0) {
          if (outW === inW) return { sort: `(_ BitVec ${String(outW)})`, text: a.text };
          return { sort: `(_ BitVec ${String(outW)})`, text: `(mod ${a.text} ${pow2Decimal(outW)})` };
        }
        return {
          sort: `(_ BitVec ${String(outW)})`,
          text: `(mod (div ${a.text} ${pow2Decimal(lo)}) ${pow2Decimal(outW)})`,
        };
      }
      return null;
    }

    if (head.kind !== "atom") return null;
    const op = head.text;
    if (op === "_" && items.length === 3 && items[1]?.kind === "atom" && items[2]?.kind === "atom") {
      const idxLit = parseIndexedBvLiteral(items[1].text, items[2].text);
      if (idxLit === null || !isStdWidth(idxLit.width)) return null;
      return { sort: `(_ BitVec ${String(idxLit.width)})`, text: idxLit.dec };
    }
    if (op === "forall" || op === "exists") return null;

    if (op === "not" && items.length === 2) {
      const a = translateExpr(items[1] as SExpr, locals);
      if (a === null || a.sort !== "Bool") return null;
      return { sort: "Bool", text: `(not ${a.text})` };
    }
    if ((op === "and" || op === "or" || op === "=>" || op === "xor") && items.length >= 2) {
      const args: string[] = [];
      for (let i = 1; i < items.length; i++) {
        const a = translateExpr(items[i] as SExpr, locals);
        if (a === null || a.sort !== "Bool") return null;
        args.push(a.text);
      }
      return { sort: "Bool", text: `(${op} ${args.join(" ")})` };
    }
    if ((op === "=" || op === "distinct") && items.length >= 3) {
      const a0 = translateExpr(items[1] as SExpr, locals);
      if (a0 === null) return null;
      const args: string[] = [a0.text];
      for (let i = 2; i < items.length; i++) {
        const ai = translateExpr(items[i] as SExpr, locals);
        if (ai === null || ai.sort !== a0.sort) return null;
        args.push(ai.text);
      }
      return { sort: "Bool", text: `(${op} ${args.join(" ")})` };
    }
    if (op === "ite" && items.length === 4) {
      const c = translateExpr(items[1] as SExpr, locals);
      const t = translateExpr(items[2] as SExpr, locals);
      const e = translateExpr(items[3] as SExpr, locals);
      if (c === null || c.sort !== "Bool" || t === null || e === null || t.sort !== e.sort) return null;
      return { sort: t.sort, text: `(ite ${c.text} ${t.text} ${e.text})` };
    }
    if (op === "let" && items.length === 3 && items[1]?.kind === "list") {
      const nextLoc = new Map<string, string>(locals);
      const bs: string[] = [];
      for (let i = 0; i < items[1].items.length; i++) {
        const b = items[1].items[i] as SExpr;
        if (b.kind !== "list" || b.items.length !== 2 || b.items[0]?.kind !== "atom") return null;
        const vName = b.items[0].text;
        if (RESERVED_HELPERS.has(vName)) return null;
        const v = translateExpr(b.items[1] as SExpr, locals);
        if (v === null) return null;
        nextLoc.set(vName, v.sort);
        bs.push(`(${vName} ${v.text})`);
      }
      const body = translateExpr(items[2] as SExpr, nextLoc);
      if (body === null) return null;
      return { sort: body.sort, text: `(let (${bs.join(" ")}) ${body.text})` };
    }
    if ((op === "bvadd" || op === "bvsub") && items.length >= 3) {
      const a0 = translateExpr(items[1] as SExpr, locals);
      if (a0 === null) return null;
      const w = parseBvWidthKey(a0.sort);
      if (w === null || !isStdWidth(w)) return null;
      needWidth(w);
      if (op === "bvadd") usedUadd.add(w);
      else usedUsub.add(w);
      const fn = (op === "bvadd" ? "uadd" : "usub") + String(w);
      let acc = a0.text;
      for (let i = 2; i < items.length; i++) {
        const ai = translateExpr(items[i] as SExpr, locals);
        if (ai === null || ai.sort !== a0.sort) return null;
        acc = `(${fn} ${acc} ${ai.text})`;
      }
      return { sort: a0.sort, text: acc };
    }
    if ((op === "bvult" || op === "bvule" || op === "bvugt" || op === "bvuge") && items.length === 3) {
      const a = translateExpr(items[1] as SExpr, locals);
      const b = translateExpr(items[2] as SExpr, locals);
      if (a === null || b === null || a.sort !== b.sort) return null;
      const w = parseBvWidthKey(a.sort);
      if (w === null || !isStdWidth(w)) return null;
      const cmp = op === "bvult" ? "<" : op === "bvule" ? "<=" : op === "bvugt" ? ">" : ">=";
      return { sort: "Bool", text: `(${cmp} ${a.text} ${b.text})` };
    }
    if (op === "bvand" && items.length === 3) {
      const n1 = items[1] as SExpr;
      const n2 = items[2] as SExpr;
      const l2 = parseBvLiteralExprBits(n2);
      const l1 = parseBvLiteralExprBits(n1);
      if (l2 !== null && isStdWidth(l2.width)) {
        const k = matchPow2MaskWidth(l2.bits);
        if (k !== null) {
          const a = translateExpr(n1, locals);
          if (a !== null && a.sort === `(_ BitVec ${String(l2.width)})`) {
            return { sort: a.sort, text: `(mod ${a.text} ${pow2Decimal(k)})` };
          }
        }
        const ak = matchPow2AlignMaskWidth(l2.bits);
        if (ak !== null) {
          const a = translateExpr(n1, locals);
          if (a !== null && a.sort === `(_ BitVec ${String(l2.width)})`) {
            const p = pow2Decimal(ak);
            return { sort: a.sort, text: `(* ${p} (div ${a.text} ${p}))` };
          }
        }
      }
      if (l1 !== null && isStdWidth(l1.width)) {
        const k = matchPow2MaskWidth(l1.bits);
        if (k !== null) {
          const a = translateExpr(n2, locals);
          if (a !== null && a.sort === `(_ BitVec ${String(l1.width)})`) {
            return { sort: a.sort, text: `(mod ${a.text} ${pow2Decimal(k)})` };
          }
        }
        const ak = matchPow2AlignMaskWidth(l1.bits);
        if (ak !== null) {
          const a = translateExpr(n2, locals);
          if (a !== null && a.sort === `(_ BitVec ${String(l1.width)})`) {
            const p = pow2Decimal(ak);
            return { sort: a.sort, text: `(* ${p} (div ${a.text} ${p}))` };
          }
        }
      }
      return null;
    }
    if (op === "bvor" && items.length === 3) {
      const n1 = items[1] as SExpr;
      const n2 = items[2] as SExpr;
      const l2 = parseBvLiteralExprBits(n2);
      const l1 = parseBvLiteralExprBits(n1);
      if (l2 !== null && isStdWidth(l2.width) && parseSmallUnsignedBits(l2.bits, 1) === 1) {
        const a = translateExpr(n1, locals);
        if (a !== null && a.sort === `(_ BitVec ${String(l2.width)})`) {
          usedBvor1 = true;
          return { sort: a.sort, text: `(bvor1 ${a.text})` };
        }
      }
      if (l1 !== null && isStdWidth(l1.width) && parseSmallUnsignedBits(l1.bits, 1) === 1) {
        const a = translateExpr(n2, locals);
        if (a !== null && a.sort === `(_ BitVec ${String(l1.width)})`) {
          usedBvor1 = true;
          return { sort: a.sort, text: `(bvor1 ${a.text})` };
        }
      }
      return null;
    }
    if (op === "bvshl" && items.length === 3) {
      const l2 = parseBvLiteralExprBits(items[2] as SExpr);
      if (l2 === null || !isStdWidth(l2.width)) return null;
      const a = translateExpr(items[1] as SExpr, locals);
      if (a === null || a.sort !== `(_ BitVec ${String(l2.width)})`) return null;
      const sh = parseSmallUnsignedBits(l2.bits, l2.width);
      if (sh === null || sh >= l2.width) {
        return { sort: a.sort, text: "0" };
      }
      if (sh === 0) return a;
      needWidth(l2.width);
      return { sort: a.sort, text: `(mod (* ${pow2Decimal(sh)} ${a.text}) M${String(l2.width)})` };
    }
    if (op === "bvlshr" && items.length === 3) {
      const l2 = parseBvLiteralExprBits(items[2] as SExpr);
      if (l2 === null || !isStdWidth(l2.width)) return null;
      const a = translateExpr(items[1] as SExpr, locals);
      if (a === null || a.sort !== `(_ BitVec ${String(l2.width)})`) return null;
      const sh = parseSmallUnsignedBits(l2.bits, l2.width);
      if (sh === null || sh >= l2.width) {
        return { sort: a.sort, text: "0" };
      }
      if (sh === 0) return a;
      return { sort: a.sort, text: `(div ${a.text} ${pow2Decimal(sh)})` };
    }
    if (op === "bvmul" && items.length === 3) {
      const n1 = items[1] as SExpr;
      const n2 = items[2] as SExpr;
      const l2 = parseBvLiteralExprBits(n2);
      const l1 = parseBvLiteralExprBits(n1);
      if (l2 !== null && isStdWidth(l2.width)) {
        const dec = unsignedDigitsToDecimal(l2.bits, 2);
        const a = dec !== null ? translateExpr(n1, locals) : null;
        if (dec !== null && a !== null && a.sort === `(_ BitVec ${String(l2.width)})`) {
          needWidth(l2.width);
          return { sort: a.sort, text: `(mod (* ${dec} ${a.text}) M${String(l2.width)})` };
        }
      }
      if (l1 !== null && isStdWidth(l1.width)) {
        const dec = unsignedDigitsToDecimal(l1.bits, 2);
        const a = dec !== null ? translateExpr(n2, locals) : null;
        if (dec !== null && a !== null && a.sort === `(_ BitVec ${String(l1.width)})`) {
          needWidth(l1.width);
          return { sort: a.sort, text: `(mod (* ${dec} ${a.text}) M${String(l1.width)})` };
        }
      }
      return null;
    }
    if (op === "concat" && items.length === 3) {
      const hiNode = items[1] as SExpr;
      const hi =
        hiNode.kind === "atom" && (hiNode.text === "#b0" || hiNode.text === "#b1")
          ? { sort: "(_ BitVec 1)", text: hiNode.text === "#b1" ? "1" : "0" }
          : translateExpr(hiNode, locals);
      const lo = translateExpr(items[2] as SExpr, locals);
      if (hi === null || lo === null) return null;
      const wHi = parseBvWidthKey(hi.sort);
      const wLo = parseBvWidthKey(lo.sort);
      if (wHi === null || wLo === null || wHi + wLo > 65) return null;
      return { sort: `(_ BitVec ${String(wHi + wLo)})`, text: `(+ (* ${pow2Decimal(wLo)} ${hi.text}) ${lo.text})` };
    }
    if (op === "select" && items.length === 3) {
      const arr = translateExpr(items[1] as SExpr, locals);
      const idx = translateExpr(items[2] as SExpr, locals);
      if (arr === null || idx === null) return null;
      const parsedArr = parseArrayBvSort(arr.sort);
      if (parsedArr === null || idx.sort !== `(_ BitVec ${String(parsedArr.idxW)})`) return null;
      const text = `(select ${arr.text} ${idx.text})`;
      if (locals.size === 0 && isStdWidth(parsedArr.elemW)) {
        needWidth(parsedArr.elemW);
        ufBounds.set(text, parsedArr.elemW);
      }
      return { sort: `(_ BitVec ${String(parsedArr.elemW)})`, text };
    }
    if (op === "store" && items.length === 4) {
      const arr = translateExpr(items[1] as SExpr, locals);
      const idx = translateExpr(items[2] as SExpr, locals);
      const val = translateExpr(items[3] as SExpr, locals);
      if (arr === null || idx === null || val === null) return null;
      const parsedArr = parseArrayBvSort(arr.sort);
      if (
        parsedArr === null ||
        idx.sort !== `(_ BitVec ${String(parsedArr.idxW)})` ||
        val.sort !== `(_ BitVec ${String(parsedArr.elemW)})`
      ) {
        return null;
      }
      return { sort: arr.sort, text: `(store ${arr.text} ${idx.text} ${val.text})` };
    }

    const sig = decls.get(op);
    if (sig !== undefined && sig.paramSorts.length === items.length - 1) {
      const args: string[] = [];
      for (let i = 0; i < sig.paramSorts.length; i++) {
        const ai = translateExpr(items[i + 1] as SExpr, locals);
        if (ai === null || ai.sort !== sig.paramSorts[i]) return null;
        args.push(ai.text);
      }
      const text = `(${op} ${args.join(" ")})`;
      const rw = parseBvWidthKey(sig.retSort);
      if (locals.size === 0 && rw !== null && isStdWidth(rw)) {
        needWidth(rw);
        ufBounds.set(text, rw);
      }
      return { sort: sig.retSort, text };
    }

    return null;
  }

  let checkSatCount = 0;
  let hasLogic = false;
  const emptyLocals = new Map<string, string>();

  for (let i = 0; i < parsed.forms.length; i++) {
    const f = parsed.forms[i] as SExpr;
    if (f.kind !== "list" || f.items.length === 0 || f.items[0]?.kind !== "atom") return null;
    const cmd = f.items[0].text;
    if (cmd === "set-logic") {
      if (f.items.length !== 2 || f.items[1]?.kind !== "atom") return null;
      const logic = f.items[1].text;
      if (logic !== "QF_AUFBV" && logic !== "QF_ABV" && logic !== "QF_UFBV" && logic !== "QF_BV") return null;
      hasLogic = true;
      continue;
    }
    if (cmd === "set-option") continue;
    if (cmd === "declare-const") {
      if (f.items.length !== 3 || f.items[1]?.kind !== "atom") return null;
      const name = f.items[1].text;
      if (RESERVED_HELPERS.has(name) || decls.has(name)) return null;
      const rs = sexprKey(f.items[2] as SExpr);
      const ms = mapBvSortKey(rs);
      if (ms === null) return null;
      decls.set(name, { paramSorts: [], retSort: rs });
      declLines.push(`(declare-const ${name} ${ms})`);
      const w = parseBvWidthKey(rs);
      if (w !== null && isStdWidth(w)) {
        needWidth(w);
        rangeAssertSet.add(`(assert (and (<= 0 ${name}) (< ${name} M${String(w)})))`);
      }
      continue;
    }
    if (cmd === "declare-fun") {
      if (f.items.length !== 4 || f.items[1]?.kind !== "atom" || f.items[2]?.kind !== "list") return null;
      const name = f.items[1].text;
      if (RESERVED_HELPERS.has(name) || decls.has(name)) return null;
      const ps: string[] = [];
      const mps: string[] = [];
      for (let p = 0; p < f.items[2].items.length; p++) {
        const psKey = sexprKey(f.items[2].items[p] as SExpr);
        const mapped = mapBvSortKey(psKey);
        if (mapped === null) return null;
        ps.push(psKey);
        mps.push(mapped);
      }
      const rs = sexprKey(f.items[3] as SExpr);
      const mrs = mapBvSortKey(rs);
      if (mrs === null) return null;
      decls.set(name, { paramSorts: ps, retSort: rs });
      declLines.push(`(declare-fun ${name} (${mps.join(" ")}) ${mrs})`);
      continue;
    }
    if (cmd === "assert") {
      if (f.items.length !== 2) return null;
      const tr = translateExpr(f.items[1] as SExpr, emptyLocals);
      if (tr === null || tr.sort !== "Bool") return null;
      const line = `(assert ${tr.text})`;
      if (!chargeOutput(line.length + 1)) return null;
      assertLines.push(line);
      continue;
    }
    if (cmd === "check-sat") {
      if (f.items.length !== 1) return null;
      checkSatCount += 1;
      continue;
    }
    return null;
  }

  if (!hasLogic || checkSatCount !== 1 || assertLines.length === 0) return null;

  const out: string[] = ["(set-logic QF_AUFLIA)", "(set-option :produce-models false)"];
  for (let i = 0; i < STD_WIDTHS.length; i++) {
    const w = STD_WIDTHS[i] as number;
    if (usedWidths.has(w)) {
      out.push(`(define-fun M${String(w)} () Int ${pow2Decimal(w)})`);
    }
    if (usedUadd.has(w)) {
      out.push(`(define-fun uadd${String(w)} ((a Int) (b Int)) Int (ite (< (+ a b) M${String(w)}) (+ a b) (- (+ a b) M${String(w)})))`);
    }
    if (usedUsub.has(w)) {
      out.push(`(define-fun usub${String(w)} ((a Int) (b Int)) Int (ite (>= a b) (- a b) (+ (- a b) M${String(w)})))`);
    }
  }
  if (usedBvor1) {
    out.push("(define-fun bvor1 ((a Int)) Int (ite (= (mod a 2) 0) (+ a 1) a))");
  }
  for (let i = 0; i < declLines.length; i++) out.push(declLines[i] as string);
  for (let i = 0; i < assertLines.length; i++) out.push(assertLines[i] as string);
  for (const [term, w] of ufBounds) {
    const ra = `(assert (and (<= 0 ${term}) (< ${term} M${String(w)})))`;
    if (!rangeAssertSet.has(ra)) {
      if (!chargeOutput(ra.length + 1)) return null;
      rangeAssertSet.add(ra);
    }
  }
  for (const ra of rangeAssertSet) out.push(ra);
  out.push("(check-sat)");
  const joined = out.join("\n");
  return joined.length <= MAX_LIA_OUTPUT_CHARS ? joined : null;
}

/**
 * Full Gate 0-checked `QF_AUFBV -> QF_AUFLIA` pipeline:
 *  1. Simplify dead byte-concat temporaries and literal `bvand` folds (`simplifyBvConcatExtracts`).
 *  2. Independently verify the simplification (`checkConcatExtractSimplification`).
 *  3. Lower to bit-precise `QF_AUFLIA` (`tryLowerQfBvToQfAuflia`).
 *  4. Independently verify the `QF_AUFBV -> QF_AUFLIA` translation (`checkBvToAufliaTranslation`).
 *
 * Returns `null` (fail closed) if any step declines or either standalone checker rejects.
 */
export function tryCheckedLowerQfBvToQfAuflia(bvSmt2: string): string | null {
  try {
    if (bvSmt2.length > MAX_LIA_OUTPUT_CHARS) return null;
    const simp = simplifyBvConcatExtracts(bvSmt2);
    if (simp.length > MAX_LIA_OUTPUT_CHARS) return null;
    if (simp !== bvSmt2) {
      const simpCheck = checkConcatExtractSimplification(bvSmt2, simp);
      if (!simpCheck.ok) return null;
    }
    const lia = tryLowerQfBvToQfAuflia(simp);
    if (lia === null) return null;
    const trCheck = checkBvToAufliaTranslation(simp, lia);
    if (!trCheck.ok) return null;
    return lia;
  } catch {
    return null;
  }
}
