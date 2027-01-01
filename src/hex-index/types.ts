/**
 * Plain-data types for the experimental `hex-index` module.
 */

import type { ProofTarget } from "../arch/targets.ts";

export type HexIndexArchId = ProofTarget;

export type RoutineSpan = {
  startLine: number;
  endLine: number;
  startOffset: number;
  endOffset: number;
  bytes: number;
  instructions: number;
};

export type StackEffect = {
  touched: boolean;
  minDelta: number;
  maxDelta: number;
  netDelta: number;
  usesFrame: boolean;
};

export type MemoryEffect = {
  reads: boolean;
  writes: boolean;
  readCount: number;
  writeCount: number;
  bases: string[];
  ripRelative: boolean;
};

export type SyscallTouch = {
  offset: number;
  line: number;
  instruction: string;
  number: number | null;
  name: string | null;
};

export type RegisterEffect = {
  read: string[];
  written: string[];
  clobbers: string[];
};

export type RoutineEntry = {
  name: string;
  funcIndex: number | null;
  exports: string[];
  span: RoutineSpan;
  tokens: number;
  chars: number;
  callers: string[];
  callees: string[];
  registers: RegisterEffect;
  stack: StackEffect;
  memory: MemoryEffect;
  syscalls: SyscallTouch[];
  internalLabels: string[];
  disasm?: string[];
};

export type IndexedInstruction = {
  offset: number;
  fileOffset: number;
  length: number;
  line: number;
  mnemonic: string;
  disasm: string;
  opClass: string;
  bytesHex: string;
  routineName: string;
  routineIndex: number;
  readsRegs: string[];
  writesRegs: string[];
  stackDelta: number;
  memReads: number;
  memWrites: number;
  memBases: string[];
  ripRelative: boolean;
  isCall: boolean;
  isTailTarget: boolean;
  branchTarget: number | null;
  syscallNumber: number | null;
  syscallName: string | null;
};

export type FileIndexSummary = {
  file: string;
  target: HexIndexArchId;
  base: number;
  basePinned: boolean;
  totalLines: number;
  totalBytes: number;
  totalChars: number;
  totalTokens: number;
  codeBytes: number;
  dataBytes: number;
  routineCount: number;
  routines: RoutineEntry[];
};

export type AnalyzedFile = {
  summary: FileIndexSummary;
  instructions: IndexedInstruction[];
  sourceLines: string[];
  lineByOffsetStart: number[];
  lineByOffsetEnd: number[];
  lineNumbers: number[];
  lineLabels: (string | null)[];
  lineComments: string[];
  lineSpanKinds: ("code" | "data")[];
  bytes: number[];
  origin: number;
};

export type AnalyzeFailure = {
  ok: false;
  code: string;
  message: string;
  line: number | null;
  offset: number | null;
};

export type AnalyzeResult = { ok: true; analyzed: AnalyzedFile } | AnalyzeFailure;

export type SearchMatchKind = "routine" | "instruction" | "line" | "bytes";

export type SearchContextLine = {
  line: number;
  text: string;
};

export type SearchMatch = {
  kind: SearchMatchKind;
  routine: string | null;
  line: number;
  offset: number;
  mnemonic: string | null;
  bytesHex: string | null;
  text: string;
  context: SearchContextLine[];
};

export type SearchReport = {
  ok: true;
  file: string;
  target: HexIndexArchId;
  base: number;
  totalMatches: number;
  returned: number;
  truncated: boolean;
  tokens: number;
  fileTokens: number;
  matches: SearchMatch[];
};

export type SliceLine = {
  line: number;
  offset: number;
  endOffset: number;
  spanKind: "code" | "data";
  label: string | null;
  bytesHex: string;
  comment: string;
  decoded: string | null;
};

export type SliceReport = {
  ok: true;
  file: string;
  target: HexIndexArchId;
  base: number;
  selector: { kind: "routine" | "label" | "lines" | "range"; value: string };
  routine: RoutineEntry | null;
  routines: string[];
  span: {
    startLine: number;
    endLine: number;
    startOffset: number;
    endOffset: number;
    bytes: number;
    lineCount: number;
  };
  tokens: number;
  fileTokens: number;
  text: string;
  lines?: SliceLine[];
};

export type ScopeSpec =
  | { kind: "bytes"; raw: string; startOffset: number; endOffset: number }
  | { kind: "lines"; raw: string; startLine: number; endLine: number }
  | { kind: "routine"; raw: string; name: string }
  | { kind: "data"; raw: string; index: number };

export type ResolvedScope = {
  spec: string;
  kind: "bytes" | "lines" | "routine" | "data";
  name: string | null;
  origin: number;
  startOffset: number | null;
  endOffset: number | null;
  startLine: number | null;
  endLine: number | null;
};
