/**
 * Deterministic token estimator for `.hex` sources and JSON tool outputs.
 *
 * Counts lexical pieces in a single O(N) pass with no external tokenizer dependency:
 *   - Runs of ASCII letters, digits, and `_`: ceil(len / 4) tokens (hex pairs and short
 *     identifiers count as 1 token each).
 *   - Runs of spaces/tabs: ceil(len / 4) tokens (matches BPE whitespace merging on aligned
 *     comment columns without overcounting padding spaces).
 *   - Newlines: 1 token each.
 *   - Other single punctuation/UTF-8 characters: 1 token each.
 */

function isWordChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 // _
  );
}

export function estimateTokens(text: string): number {
  const len = text.length;
  if (len === 0) {
    return 0;
  }
  let tokens = 0;
  let i = 0;
  while (i < len) {
    const ch = text.charCodeAt(i);
    if (ch === 10) {
      tokens += 1;
      i += 1;
      continue;
    }
    if (ch === 13) {
      i += 1;
      continue;
    }
    if (ch === 32 || ch === 9) {
      const start = i;
      while (i < len) {
        const c = text.charCodeAt(i);
        if (c !== 32 && c !== 9) break;
        i += 1;
      }
      const run = i - start;
      tokens += Math.ceil(run / 4);
      continue;
    }
    if (isWordChar(ch)) {
      const start = i;
      while (i < len && isWordChar(text.charCodeAt(i))) {
        i += 1;
      }
      const run = i - start;
      tokens += Math.ceil(run / 4);
      continue;
    }
    tokens += 1;
    i += 1;
  }
  return tokens;
}

export type LineTokenPrefixSums = {
  /** prefixTokens[k] = total tokens across lines[0..k-1] excluding inter-line newlines. */
  prefixTokens: number[];
  /** prefixChars[k] = total chars across lines[0..k-1] excluding inter-line newlines. */
  prefixChars: number[];
  lineCount: number;
};

/**
 * Tokenizes every source line once in O(totalChars) and stores prefix sums so any
 * `[startIdx, endIdxExclusive)` routine span can be measured in O(1) time.
 */
export function buildLineTokenPrefixSums(lines: readonly string[]): LineTokenPrefixSums {
  const n = lines.length;
  const prefixTokens: number[] = new Array<number>(n + 1);
  const prefixChars: number[] = new Array<number>(n + 1);
  prefixTokens[0] = 0;
  prefixChars[0] = 0;
  let tokAcc = 0;
  let charAcc = 0;
  for (let i = 0; i < n; i++) {
    const line = lines[i] as string;
    tokAcc += estimateTokens(line);
    charAcc += line.length;
    prefixTokens[i + 1] = tokAcc;
    prefixChars[i + 1] = charAcc;
  }
  return { prefixTokens, prefixChars, lineCount: n };
}

export function rangeTokensFromPrefix(
  sums: LineTokenPrefixSums,
  startIdx: number,
  endIdxExclusive: number,
): number {
  const lo = startIdx < 0 ? 0 : startIdx;
  const hi = endIdxExclusive > sums.lineCount ? sums.lineCount : endIdxExclusive;
  if (hi <= lo) {
    return 0;
  }
  const lineTokens = (sums.prefixTokens[hi] as number) - (sums.prefixTokens[lo] as number);
  return lineTokens + (hi - lo - 1);
}

export function rangeCharsFromPrefix(
  sums: LineTokenPrefixSums,
  startIdx: number,
  endIdxExclusive: number,
): number {
  const lo = startIdx < 0 ? 0 : startIdx;
  const hi = endIdxExclusive > sums.lineCount ? sums.lineCount : endIdxExclusive;
  if (hi <= lo) {
    return 0;
  }
  const lineChars = (sums.prefixChars[hi] as number) - (sums.prefixChars[lo] as number);
  return lineChars + (hi - lo - 1);
}

export function estimateLinesTokens(lines: readonly string[], startIdx: number, endIdxExclusive: number): number {
  let tokens = 0;
  const lo = startIdx < 0 ? 0 : startIdx;
  const hi = endIdxExclusive > lines.length ? lines.length : endIdxExclusive;
  for (let i = lo; i < hi; i++) {
    tokens += estimateTokens(lines[i] as string);
    if (i + 1 < hi) {
      tokens += 1; // newline separator
    }
  }
  return tokens;
}

export function countLinesChars(lines: readonly string[], startIdx: number, endIdxExclusive: number): number {
  let chars = 0;
  const lo = startIdx < 0 ? 0 : startIdx;
  const hi = endIdxExclusive > lines.length ? lines.length : endIdxExclusive;
  for (let i = lo; i < hi; i++) {
    chars += (lines[i] as string).length;
    if (i + 1 < hi) {
      chars += 1;
    }
  }
  return chars;
}
