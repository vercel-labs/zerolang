/**
 * Barrel exports for `hex-index` (`index`, `search`, `slice`, and `--scope`).
 */
export { analyzeHexText, routineNameForLine, routineNameForOffset } from "./analyze.ts";
export { HEX_INDEX_COMMANDS, runHexIndexCommand, type HexIndexCliResult } from "./cli.ts";
export {
  buildHexIndex,
  DEFAULT_RAW_INDEX_LIMIT,
  formatIndexRaw,
  MAX_RAW_INDEX_LIMIT,
  type IndexReport,
  type IndexResult,
} from "./index-cmd.ts";
export {
  MAX_HEX_INDEX_FILE_BYTES,
  readHexFileBounded,
  resolveHexIndexTarget,
} from "./parse.ts";
export {
  buildScopedLintPayload,
  buildScopedOffsetsPayload,
  buildScopedValidateWasmPayload,
  buildScopedVerifyElfPayload,
  buildScopedVerifyLeafPayload,
  buildScopedVerifyWasmLeafPayload,
  parseScopeSpec,
  resolveScopeForElf,
  resolveScopeForHexSource,
  resolveScopeForWasmBinary,
} from "./scope.ts";
export { interceptScopedCheck } from "./scoped-check.ts";
export {
  DEFAULT_SEARCH_LIMIT,
  MAX_SEARCH_CONTEXT,
  MAX_SEARCH_LIMIT,
  formatSearchRaw,
  parseBytePattern,
  searchHexText,
  type SearchQuery,
  type SearchResult,
} from "./search-cmd.ts";
export {
  MAX_SLICE_CONTEXT,
  parseByteRangeSpec,
  parseLineRangeSpec,
  sliceHexText,
  type SliceOptions,
  type SliceResult,
  type SliceSelector,
} from "./slice-cmd.ts";
export { countLinesChars, estimateLinesTokens, estimateTokens } from "./tokens.ts";
export type {
  AnalyzeFailure,
  AnalyzeResult,
  AnalyzedFile,
  FileIndexSummary,
  HexIndexArchId,
  IndexedInstruction,
  MemoryEffect,
  RegisterEffect,
  ResolvedScope,
  RoutineEntry,
  RoutineSpan,
  ScopeSpec,
  SearchContextLine,
  SearchMatch,
  SearchMatchKind,
  SearchReport,
  SliceLine,
  SliceReport,
  StackEffect,
  SyscallTouch,
} from "./types.ts";
