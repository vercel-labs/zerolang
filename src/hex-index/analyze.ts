/**
 * Fail-closed routine discovery and static analysis for `.hex` files across
 * `linux-x86_64`, `linux-aarch64`, and `wasm32`.
 *
 * Read-only lab equipment: decodes bytes through zerolang's primary and cross-check
 * decoders, refuses undecodable or disagreeing code spans, and never writes or moves bytes.
 */
import { archById, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import { crossCheckWasmInstructions, crossCheckWasmModule } from "../wasm/cross-check.ts";
import {
  decodeWasmInstructions,
  decodeWasmModule,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
  type WasmInsn,
} from "../wasm/decode.ts";
import { normalizeWasmFeatures, type WasmFeatureSet } from "../wasm/types.ts";
import { WASM_MAGIC, WASM_VERSION } from "../wasm/types.ts";
import {
  buildByteLineIndex,
  extractCodeSpans,
  findByteLineIdx,
  formatOffsetHex,
  inspectElf64Prefix,
  lineForByteOffset,
  parseHexSource,
  resolveOrigin,
  type ByteLineIndex,
} from "./parse.ts";
import {
  buildLineTokenPrefixSums,
  rangeCharsFromPrefix,
  rangeTokensFromPrefix,
} from "./tokens.ts";
import { formatNativeDisasm, formatWasmDisasm } from "./disasm.ts";
import type {
  AnalyzeResult,
  HexIndexArchId,
  IndexedInstruction,
  RoutineEntry,
  SyscallTouch,
} from "./types.ts";

function lookupX64SyscallName(num: number): string | null {
  switch (num) {
    case 0: return "read";
    case 1: return "write";
    case 2: return "open";
    case 3: return "close";
    case 4: return "stat";
    case 5: return "fstat";
    case 6: return "lstat";
    case 7: return "poll";
    case 8: return "lseek";
    case 9: return "mmap";
    case 10: return "mprotect";
    case 11: return "munmap";
    case 12: return "brk";
    case 16: return "ioctl";
    case 17: return "pread64";
    case 18: return "pwrite64";
    case 19: return "readv";
    case 20: return "writev";
    case 21: return "access";
    case 22: return "pipe";
    case 32: return "dup";
    case 33: return "dup2";
    case 35: return "nanosleep";
    case 39: return "getpid";
    case 41: return "socket";
    case 42: return "connect";
    case 43: return "accept";
    case 44: return "sendto";
    case 45: return "recvfrom";
    case 48: return "shutdown";
    case 49: return "bind";
    case 50: return "listen";
    case 56: return "clone";
    case 57: return "fork";
    case 59: return "execve";
    case 60: return "exit";
    case 61: return "wait4";
    case 62: return "kill";
    case 63: return "uname";
    case 72: return "fcntl";
    case 78: return "getdents";
    case 79: return "getcwd";
    case 80: return "chdir";
    case 82: return "rename";
    case 83: return "mkdir";
    case 84: return "rmdir";
    case 85: return "creat";
    case 86: return "link";
    case 87: return "unlink";
    case 88: return "symlink";
    case 89: return "readlink";
    case 90: return "chmod";
    case 95: return "umask";
    case 96: return "gettimeofday";
    case 102: return "getuid";
    case 104: return "getgid";
    case 107: return "geteuid";
    case 108: return "getegid";
    case 137: return "statfs";
    case 158: return "arch_prctl";
    case 202: return "futex";
    case 217: return "getdents64";
    case 228: return "clock_gettime";
    case 231: return "exit_group";
    case 257: return "openat";
    case 262: return "newfstatat";
    case 263: return "unlinkat";
    case 265: return "linkat";
    case 266: return "symlinkat";
    case 267: return "readlinkat";
    case 268: return "fchmodat";
    case 280: return "utimensat";
    case 293: return "pipe2";
    case 302: return "prlimit64";
    case 318: return "getrandom";
    case 332: return "statx";
    default: return null;
  }
}

function lookupArm64SyscallName(num: number): string | null {
  switch (num) {
    case 17: return "getcwd";
    case 23: return "dup";
    case 24: return "dup3";
    case 25: return "fcntl";
    case 29: return "ioctl";
    case 34: return "mkdirat";
    case 35: return "unlinkat";
    case 36: return "symlinkat";
    case 37: return "linkat";
    case 38: return "renameat";
    case 48: return "faccessat";
    case 49: return "chdir";
    case 56: return "openat";
    case 57: return "close";
    case 59: return "pipe2";
    case 61: return "getdents64";
    case 62: return "lseek";
    case 63: return "read";
    case 64: return "write";
    case 65: return "readv";
    case 66: return "writev";
    case 67: return "pread64";
    case 68: return "pwrite64";
    case 78: return "readlinkat";
    case 79: return "newfstatat";
    case 80: return "fstat";
    case 93: return "exit";
    case 94: return "exit_group";
    case 98: return "futex";
    case 101: return "nanosleep";
    case 113: return "clock_gettime";
    case 129: return "kill";
    case 160: return "uname";
    case 172: return "getpid";
    case 174: return "getuid";
    case 175: return "geteuid";
    case 176: return "getgid";
    case 177: return "getegid";
    case 198: return "socket";
    case 200: return "bind";
    case 201: return "listen";
    case 202: return "accept";
    case 203: return "connect";
    case 206: return "sendto";
    case 207: return "recvfrom";
    case 210: return "shutdown";
    case 214: return "brk";
    case 215: return "munmap";
    case 220: return "clone";
    case 221: return "execve";
    case 222: return "mmap";
    case 226: return "mprotect";
    case 260: return "wait4";
    case 278: return "getrandom";
    case 291: return "statx";
    default: return null;
  }
}

function addUnique(list: string[], value: string): void {
  if (list.indexOf(value) < 0) {
    list.push(value);
  }
}

function sortedFromSet(values: Set<string>): string[] {
  const out: string[] = [];
  for (const v of values) {
    out.push(v);
  }
  out.sort();
  return out;
}

function sortedUnique(list: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < list.length; i++) {
    const v = list[i] as string;
    if (out.indexOf(v) < 0) {
      out.push(v);
    }
  }
  out.sort();
  return out;
}

function hasWasmHeader(bytes: readonly number[]): boolean {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== WASM_MAGIC[i]) return false;
    if (bytes[4 + i] !== WASM_VERSION[i]) return false;
  }
  return true;
}

type NativeInsnRecord = {
  spanIndex: number;
  absOffset: number;
  endAbsOffset: number;
  line: number;
  insn: DecodedInsn;
  absBranchTarget: number | null;
};

function insnMnemonicForArch(arch: ArchDescriptor, insn: DecodedInsn): string {
  if (arch.id === "linux-x86_64" && insn.opName === "jcc" && insn.condition !== null) {
    return "j" + insn.condition;
  }
  return insn.opName;
}

export const MAX_CLOBBER_PROPAGATION_STEPS = 200_000;

function analyzeNativeHex(
  map: ByteSourceMap,
  arch: ArchDescriptor,
  base: number | null,
  maxClobberSteps: number = MAX_CLOBBER_PROPAGATION_STEPS,
): AnalyzeResult {
  const origin = resolveOrigin(map, base);
  const lineIndex = buildByteLineIndex(map);
  const elfPrefix = inspectElf64Prefix(map.bytes);

  if (elfPrefix !== null && elfPrefix.machine !== arch.elfMachine) {
    return {
      ok: false,
      code: "target-mismatch",
      message:
        `ELF64 e_machine ${String(elfPrefix.machine)} does not match target ${arch.id} ` +
        `(expected ${String(arch.elfMachine)})`,
      line: 1,
      offset: origin,
    };
  }

  const spans = extractCodeSpans(map, elfPrefix);
  const allRecords: NativeInsnRecord[] = [];
  const offsetToRecordIdx = new Map<number, number>();
  let codeBytes = 0;

  for (let s = 0; s < spans.length; s++) {
    const span = spans[s]!;
    const spanBytes = map.bytes.slice(span.startByte, span.endByte);
    codeBytes += spanBytes.length;

    const decoded = decodeForArch(arch, spanBytes);
    if (decoded.ok === false) {
      const failAbs = span.startByte + decoded.offset;
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: lineForByteOffset(lineIndex, failAbs),
        offset: origin + failAbs,
      };
    }

    const checked = crossCheckForArch(arch, spanBytes, decoded.insns);
    if (checked.ok === false) {
      const firstOff =
        checked.disagreements.length > 0
          ? (checked.disagreements[0] as { offset: number }).offset
          : 0;
      const failAbs = span.startByte + firstOff;
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        line: lineForByteOffset(lineIndex, failAbs),
        offset: origin + failAbs,
      };
    }

    for (let i = 0; i < decoded.insns.length; i++) {
      const insn = decoded.insns[i] as DecodedInsn;
      const absOffset = span.startByte + insn.offset;
      const absBranchTarget = insn.branchTarget !== null ? span.startByte + insn.branchTarget : null;
      const recIdx = allRecords.length;
      offsetToRecordIdx.set(absOffset, recIdx);
      allRecords.push({
        spanIndex: s,
        absOffset,
        endAbsOffset: absOffset + insn.length,
        line: lineForByteOffset(lineIndex, absOffset),
        insn,
        absBranchTarget,
      });
    }
  }

  // Collect direct call targets that land on decoded instructions.
  const callTargets = new Set<number>();
  for (let i = 0; i < allRecords.length; i++) {
    const rec = allRecords[i] as NativeInsnRecord;
    if (rec.insn.branchKind === "call" && rec.absBranchTarget !== null) {
      if (offsetToRecordIdx.has(rec.absBranchTarget)) {
        callTargets.add(rec.absBranchTarget);
      }
    }
  }

  // Determine routine entry indices into `allRecords`.
  const routineStartIndices: number[] = [];
  let maxForwardTargetInSpan = -1;
  let prevSpan = -1;
  let prevWasRet = false;

  for (let i = 0; i < allRecords.length; i++) {
    const rec = allRecords[i] as NativeInsnRecord;
    const isNewSpan = rec.spanIndex !== prevSpan;
    if (isNewSpan) {
      maxForwardTargetInSpan = -1;
      prevWasRet = false;
      prevSpan = rec.spanIndex;
    }

    const isCallTarget = callTargets.has(rec.absOffset);
    const hasLabelHere = lineIndex.labelsAtOffset.has(rec.absOffset);
    const startsAfterRet =
      prevWasRet && hasLabelHere && rec.absOffset > maxForwardTargetInSpan;

    if (isNewSpan || isCallTarget || startsAfterRet) {
      routineStartIndices.push(i);
      maxForwardTargetInSpan = -1;
    }

    if (
      (rec.insn.branchKind === "jmp" || rec.insn.branchKind === "jcc") &&
      rec.absBranchTarget !== null &&
      rec.absBranchTarget > rec.absOffset
    ) {
      const targetIdx = offsetToRecordIdx.get(rec.absBranchTarget);
      if (
        targetIdx !== undefined &&
        (allRecords[targetIdx] as NativeInsnRecord).spanIndex === rec.spanIndex
      ) {
        if (rec.absBranchTarget > maxForwardTargetInSpan) {
          maxForwardTargetInSpan = rec.absBranchTarget;
        }
      }
    }

    prevWasRet =
      rec.insn.branchKind === "ret" ||
      rec.insn.opName === "ret" ||
      rec.insn.opClass === "ret";
  }

  // Name each routine deterministically and map entry absOffset -> routine index.
  const entryOffsetToRoutineIdx = new Map<number, number>();
  const usedNames = new Map<string, number>();
  const routineNames: string[] = [];
  const routineRanges: { startRec: number; endRec: number }[] = [];

  for (let r = 0; r < routineStartIndices.length; r++) {
    const startRec = routineStartIndices[r] as number;
    const endRec =
      r + 1 < routineStartIndices.length
        ? (routineStartIndices[r + 1] as number)
        : allRecords.length;
    routineRanges.push({ startRec, endRec });

    const first = allRecords[startRec] as NativeInsnRecord;
    const labelDefs = lineIndex.labelsAtOffset.get(first.absOffset);
    let baseName: string;
    if (labelDefs !== undefined && labelDefs.length > 0) {
      baseName = (labelDefs[0] as { label: string; line: number }).label;
    } else if (elfPrefix !== null && elfPrefix.entryFileOffset === first.absOffset) {
      baseName = "_start";
    } else {
      baseName = "sub_" + formatOffsetHex(origin + first.absOffset);
    }

    const prevCount = usedNames.get(baseName);
    let finalName = baseName;
    if (prevCount !== undefined) {
      finalName = baseName + "@" + formatOffsetHex(origin + first.absOffset);
      usedNames.set(baseName, prevCount + 1);
    } else {
      usedNames.set(baseName, 1);
    }
    routineNames.push(finalName);
    entryOffsetToRoutineIdx.set(first.absOffset, r);
  }

  // Build callers/callees graph and per-routine static summaries.
  const callersSets: Set<string>[] = [];
  const calleesSets: Set<string>[] = [];
  for (let r = 0; r < routineRanges.length; r++) {
    callersSets.push(new Set<string>());
    calleesSets.push(new Set<string>());
  }

  const tokenPrefix = buildLineTokenPrefixSums(map.sourceLines);
  const instructions: IndexedInstruction[] = [];
  const routines: RoutineEntry[] = [];
  const frameBaseRegs: readonly string[] =
    arch.id === "linux-aarch64" ? ["sp", "x29"] : ["rsp", "rbp"];
  const syscallReg = arch.id === "linux-aarch64" ? "x8" : "rax";
  const callCalleeIdxSets: Set<number>[] = [];
  const tailCalleeIdxSets: Set<number>[] = [];
  const preservedSets: Set<string>[] = [];
  const clobberSets: Set<string>[] = [];
  for (let r = 0; r < routineRanges.length; r++) {
    callCalleeIdxSets.push(new Set<number>());
    tailCalleeIdxSets.push(new Set<number>());
    preservedSets.push(new Set<string>());
    clobberSets.push(new Set<string>());
  }

  for (let r = 0; r < routineRanges.length; r++) {
    const range = routineRanges[r]!;
    const name = routineNames[r] as string;
    const first = allRecords[range.startRec] as NativeInsnRecord;
    const last = allRecords[range.endRec - 1] as NativeInsnRecord;

    // Determine source line span (include immediately preceding label-only line for entry offset).
    let startLine = first.line;
    const entryLabels = lineIndex.labelsAtOffset.get(first.absOffset);
    if (entryLabels !== undefined && entryLabels.length > 0) {
      const lblLine = (entryLabels[0] as { label: string; line: number }).line;
      if (lblLine < startLine) {
        startLine = lblLine;
      }
    }
    const endLine = last.line;

    // Collect basic-block leaders inside this routine for sound syscall-number tracking.
    const bbLeaders = new Set<number>();
    bbLeaders.add(first.absOffset);
    for (let i = range.startRec; i < range.endRec; i++) {
      const rec = allRecords[i] as NativeInsnRecord;
      if (rec.absBranchTarget !== null) {
        bbLeaders.add(rec.absBranchTarget);
      }
      if (
        (rec.insn.branchKind !== null || rec.insn.terminates) &&
        i + 1 < range.endRec
      ) {
        bbLeaders.add((allRecords[i + 1] as NativeInsnRecord).absOffset);
      }
      if (lineIndex.labelsAtOffset.has(rec.absOffset)) {
        bbLeaders.add(rec.absOffset);
      }
    }

    const regsRead: string[] = [];
    const regsWritten: string[] = [];
    const memBases: string[] = [];
    const syscalls: SyscallTouch[] = [];
    const internalLabels: string[] = [];
    const internalLabelSet = new Set<string>();
    let readCount = 0;
    let writeCount = 0;
    let ripRelative = false;
    let curStackDelta = 0;
    let minStackDelta = 0;
    let maxStackDelta = 0;
    let usesFrame = false;
    let stackTouched = false;
    let trackedSyscallConst: number | null = null;

    for (let i = range.startRec; i < range.endRec; i++) {
      const rec = allRecords[i] as NativeInsnRecord;
      const insn = rec.insn;

      if (bbLeaders.has(rec.absOffset)) {
        trackedSyscallConst = null;
      }

      // Internal labels (any label inside the routine after its entry offset).
      if (rec.absOffset !== first.absOffset) {
        const lbls = lineIndex.labelsAtOffset.get(rec.absOffset);
        if (lbls !== undefined) {
          for (let li = 0; li < lbls.length; li++) {
            const lbl = (lbls[li] as { label: string; line: number }).label;
            if (!internalLabelSet.has(lbl)) {
              internalLabelSet.add(lbl);
              internalLabels.push(lbl);
            }
          }
        }
      }

      // Registers read/written by this instruction.
      const insnReads: string[] = [];
      const insnWrites: string[] = [];
      for (let k = 0; k < insn.readsRegs.length; k++) {
        const norm = archNormalizeReg(arch, insn.readsRegs[k] as string);
        if (norm !== "xzr") {
          addUnique(insnReads, norm);
          addUnique(regsRead, norm);
        }
      }
      for (let k = 0; k < insn.writesRegs.length; k++) {
        const norm = archNormalizeReg(arch, insn.writesRegs[k] as string);
        if (norm !== "xzr") {
          addUnique(insnWrites, norm);
          addUnique(regsWritten, norm);
        }
      }

      // Memory accesses.
      let insnMemReads = 0;
      let insnMemWrites = 0;
      const insnMemBases: string[] = [];
      let insnRipRel = false;
      for (let m = 0; m < insn.memAccess.length; m++) {
        const acc = insn.memAccess[m]!;
        if (acc.kind === "read" || acc.kind === "readwrite") {
          readCount += 1;
          insnMemReads += 1;
        }
        if (acc.kind === "write" || acc.kind === "readwrite") {
          writeCount += 1;
          insnMemWrites += 1;
        }
        if (acc.ripRelative) {
          ripRelative = true;
          insnRipRel = true;
          addUnique(memBases, "rip");
          addUnique(insnMemBases, "rip");
        }
        if (acc.base !== null) {
          const normBase = archNormalizeReg(arch, acc.base);
          if (normBase !== "xzr") {
            addUnique(memBases, normBase);
            addUnique(insnMemBases, normBase);
            addUnique(insnReads, normBase);
            addUnique(regsRead, normBase);
            if (frameBaseRegs.indexOf(normBase) >= 0) {
              usesFrame = true;
              stackTouched = true;
            }
          }
        }
        if (acc.index !== null) {
          const normIdx = archNormalizeReg(arch, acc.index);
          if (normIdx !== "xzr") {
            addUnique(insnReads, normIdx);
            addUnique(regsRead, normIdx);
          }
        }
      }

      // Stack tracking.
      if (insn.stackDelta !== 0) {
        curStackDelta += insn.stackDelta;
        if (curStackDelta < minStackDelta) minStackDelta = curStackDelta;
        if (curStackDelta > maxStackDelta) maxStackDelta = curStackDelta;
        stackTouched = true;
      }
      if (
        insnReads.indexOf(arch.stackReg) >= 0 ||
        insnWrites.indexOf(arch.stackReg) >= 0
      ) {
        stackTouched = true;
      }

      // Call / tail-call tracking.
      let isCall = false;
      let isTailTarget = false;
      if (insn.branchKind === "call") {
        isCall = true;
        if (rec.absBranchTarget === null) {
          (calleesSets[r] as Set<string>).add("indirect");
        } else {
          const targetRoutineIdx = entryOffsetToRoutineIdx.get(rec.absBranchTarget);
          if (targetRoutineIdx !== undefined) {
            const targetName = routineNames[targetRoutineIdx] as string;
            (calleesSets[r] as Set<string>).add(targetName);
            (callersSets[targetRoutineIdx] as Set<string>).add(name);
            (callCalleeIdxSets[r] as Set<number>).add(targetRoutineIdx);
          } else {
            (calleesSets[r] as Set<string>).add(
              "offset:0x" + formatOffsetHex(origin + rec.absBranchTarget),
            );
          }
        }
      } else if (
        (insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
        rec.absBranchTarget !== null
      ) {
        const targetRoutineIdx = entryOffsetToRoutineIdx.get(rec.absBranchTarget);
        if (targetRoutineIdx !== undefined && targetRoutineIdx !== r) {
          isTailTarget = true;
          const targetName = routineNames[targetRoutineIdx] as string;
          (calleesSets[r] as Set<string>).add(targetName);
          (callersSets[targetRoutineIdx] as Set<string>).add(name);
          (tailCalleeIdxSets[r] as Set<number>).add(targetRoutineIdx);
        }
      }

      // Syscall detection and constant syscall-number tracking.
      let syscallNumber: number | null = null;
      let syscallName: string | null = null;
      if (insn.opClass === "syscall") {
        syscallNumber = trackedSyscallConst;
        if (syscallNumber !== null) {
          syscallName =
            arch.id === "linux-aarch64"
              ? lookupArm64SyscallName(syscallNumber)
              : lookupX64SyscallName(syscallNumber);
        }
        syscalls.push({
          offset: origin + rec.absOffset,
          line: rec.line,
          instruction: insn.opName,
          number: syscallNumber,
          name: syscallName,
        });
        trackedSyscallConst = null;
      } else {
        trackedSyscallConst = updateSyscallConst(arch, syscallReg, insn, insnWrites, trackedSyscallConst);
      }

      const mnem = insnMnemonicForArch(arch, insn);
      const resolvedBranch = rec.absBranchTarget !== null ? origin + rec.absBranchTarget : null;
      instructions.push({
        offset: origin + rec.absOffset,
        fileOffset: rec.absOffset,
        length: insn.length,
        line: rec.line,
        mnemonic: mnem,
        disasm: formatNativeDisasm(arch, insn, mnem, resolvedBranch),
        opClass: insn.opClass,
        bytesHex: insn.bytesHex,
        routineName: name,
        routineIndex: r,
        readsRegs: insnReads,
        writesRegs: insnWrites,
        stackDelta: insn.stackDelta,
        memReads: insnMemReads,
        memWrites: insnMemWrites,
        memBases: insnMemBases,
        ripRelative: insnRipRel,
        isCall,
        isTailTarget,
        branchTarget: resolvedBranch,
        syscallNumber,
        syscallName,
      });
    }

    const sortedRead = sortedUnique(regsRead);
    const sortedWritten = sortedUnique(regsWritten);
    const preserved = computePreservedStackRegs(
      arch,
      allRecords,
      range.startRec,
      range.endRec,
      bbLeaders,
      entryOffsetToRoutineIdx,
      r,
    );
    preservedSets[r] = preserved;
    const directClobbers = clobberSets[r] as Set<string>;
    for (let wi = 0; wi < sortedWritten.length; wi++) {
      const reg = sortedWritten[wi] as string;
      if (reg === arch.stackReg || reg === "xzr" || preserved.has(reg)) {
        continue;
      }
      directClobbers.add(reg);
    }
    const sortedBases = sortedUnique(memBases);
    const routineTokens = rangeTokensFromPrefix(tokenPrefix, startLine - 1, endLine);
    const routineChars = rangeCharsFromPrefix(tokenPrefix, startLine - 1, endLine);

    routines.push({
      name,
      funcIndex: null,
      exports: [],
      span: {
        startLine,
        endLine,
        startOffset: origin + first.absOffset,
        endOffset: origin + last.endAbsOffset,
        bytes: last.endAbsOffset - first.absOffset,
        instructions: range.endRec - range.startRec,
      },
      tokens: routineTokens,
      chars: routineChars,
      callers: [],
      callees: [],
      registers: {
        read: sortedRead,
        written: sortedWritten,
        clobbers: [],
      },
      stack: {
        touched: stackTouched,
        minDelta: minStackDelta,
        maxDelta: maxStackDelta,
        netDelta: curStackDelta,
        usesFrame,
      },
      memory: {
        reads: readCount > 0,
        writes: writeCount > 0,
        readCount,
        writeCount,
        bases: sortedBases,
        ripRelative,
      },
      syscalls,
      internalLabels,
    });
  }

  // Propagate callee clobbers transitively across in-file calls and tail calls using a
  // reverse-edge FIFO worklist over compact register bitmasks, capped by a strict work budget.
  // Normal calls return to the caller's epilogue (so `callerPreserved` masks them);
  // tail calls jump out to the callee and return directly to the caller's caller,
  // so tail-callee clobbers escape unfiltered by `callerPreserved`.
  const regToBit = new Map<string, number>();
  const bitToReg: string[] = [];
  const internReg = (reg: string): number => {
    const existing = regToBit.get(reg);
    if (existing !== undefined) return existing;
    const id = bitToReg.length;
    regToBit.set(reg, id);
    bitToReg.push(reg);
    return id;
  };
  for (let r = 0; r < routines.length; r++) {
    for (const reg of clobberSets[r] as Set<string>) internReg(reg);
    for (const reg of preservedSets[r] as Set<string>) internReg(reg);
  }
  const numRoutines = routines.length;
  const words = bitToReg.length > 0 ? ((bitToReg.length + 31) >>> 5) : 1;
  const clobberBits = new Uint32Array(numRoutines * words);
  const preservedBits = new Uint32Array(numRoutines * words);
  const callCallersOf: number[][] = [];
  const tailCallersOf: number[][] = [];
  for (let r = 0; r < numRoutines; r++) {
    callCallersOf.push([]);
    tailCallersOf.push([]);
    const base = r * words;
    for (const reg of clobberSets[r] as Set<string>) {
      const id = regToBit.get(reg) as number;
      clobberBits[base + (id >>> 5)] = ((clobberBits[base + (id >>> 5)] as number) | (1 << (id & 31))) >>> 0;
    }
    for (const reg of preservedSets[r] as Set<string>) {
      const id = regToBit.get(reg) as number;
      preservedBits[base + (id >>> 5)] = ((preservedBits[base + (id >>> 5)] as number) | (1 << (id & 31))) >>> 0;
    }
  }
  for (let r = 0; r < numRoutines; r++) {
    for (const calleeIdx of callCalleeIdxSets[r] as Set<number>) {
      (callCallersOf[calleeIdx] as number[]).push(r);
    }
    for (const calleeIdx of tailCalleeIdxSets[r] as Set<number>) {
      (tailCallersOf[calleeIdx] as number[]).push(r);
    }
  }

  const queue: number[] = [];
  const inQueue = new Uint8Array(numRoutines);
  for (let r = 0; r < numRoutines; r++) {
    const base = r * words;
    let nonZero = false;
    for (let w = 0; w < words; w++) {
      if ((clobberBits[base + w] as number) !== 0) {
        nonZero = true;
        break;
      }
    }
    if (nonZero && ((callCallersOf[r] as number[]).length > 0 || (tailCallersOf[r] as number[]).length > 0)) {
      queue.push(r);
      inQueue[r] = 1;
    }
  }

  let qHead = 0;
  let propSteps = 0;
  let budgetExceeded = false;
  while (qHead < queue.length) {
    if (propSteps >= maxClobberSteps) {
      budgetExceeded = true;
      break;
    }
    const calleeIdx = queue[qHead] as number;
    qHead += 1;
    inQueue[calleeIdx] = 0;
    const calleeBase = calleeIdx * words;

    const callCallers = callCallersOf[calleeIdx] as number[];
    for (let ci = 0; ci < callCallers.length; ci++) {
      propSteps += 1;
      if (propSteps > maxClobberSteps) {
        budgetExceeded = true;
        break;
      }
      const callerIdx = callCallers[ci] as number;
      const callerBase = callerIdx * words;
      let updated = false;
      for (let w = 0; w < words; w++) {
        const cur = clobberBits[callerBase + w] as number;
        const added = ((clobberBits[calleeBase + w] as number) & ~(preservedBits[callerBase + w] as number)) >>> 0;
        const next = (cur | added) >>> 0;
        if (next !== cur) {
          clobberBits[callerBase + w] = next;
          updated = true;
        }
      }
      if (updated && inQueue[callerIdx] === 0) {
        queue.push(callerIdx);
        inQueue[callerIdx] = 1;
      }
    }
    if (budgetExceeded) break;

    const tailCallers = tailCallersOf[calleeIdx] as number[];
    for (let ci = 0; ci < tailCallers.length; ci++) {
      propSteps += 1;
      if (propSteps > maxClobberSteps) {
        budgetExceeded = true;
        break;
      }
      const callerIdx = tailCallers[ci] as number;
      const callerBase = callerIdx * words;
      let updated = false;
      for (let w = 0; w < words; w++) {
        const cur = clobberBits[callerBase + w] as number;
        const next = (cur | (clobberBits[calleeBase + w] as number)) >>> 0;
        if (next !== cur) {
          clobberBits[callerBase + w] = next;
          updated = true;
        }
      }
      if (updated && inQueue[callerIdx] === 0) {
        queue.push(callerIdx);
        inQueue[callerIdx] = 1;
      }
    }
    if (budgetExceeded) break;
  }

  if (budgetExceeded) {
    return {
      ok: false,
      code: "analysis-budget-exceeded",
      message:
        "clobber propagation analysis budget exceeded (" +
        String(maxClobberSteps) +
        " steps)",
      line: null,
      offset: null,
    };
  }

  for (let r = 0; r < numRoutines; r++) {
    const entry = routines[r] as RoutineEntry;
    entry.callers = sortedFromSet(callersSets[r] as Set<string>);
    entry.callees = sortedFromSet(calleesSets[r] as Set<string>);
    const base = r * words;
    const outClobbers: string[] = [];
    for (let w = 0; w < words; w++) {
      let bits = clobberBits[base + w] as number;
      while (bits !== 0) {
        const lsb = bits & -bits;
        const bitPos = 31 - Math.clz32(lsb);
        const regIdx = (w << 5) + bitPos;
        if (regIdx < bitToReg.length) {
          outClobbers.push(bitToReg[regIdx] as string);
        }
        bits = (bits ^ lsb) >>> 0;
      }
    }
    outClobbers.sort();
    entry.registers.clobbers = outClobbers;
  }

  const totalTokens = rangeTokensFromPrefix(tokenPrefix, 0, map.sourceLines.length);
  const totalChars = rangeCharsFromPrefix(tokenPrefix, 0, map.sourceLines.length);

  return {
    ok: true,
    analyzed: {
      summary: {
        file: map.file,
        target: arch.id,
        base: origin,
        basePinned: base !== null,
        totalLines: map.sourceLines.length,
        totalBytes: map.bytes.length,
        totalChars,
        totalTokens,
        codeBytes,
        dataBytes: map.bytes.length - codeBytes,
        routineCount: routines.length,
        routines,
      },
      instructions,
      sourceLines: map.sourceLines,
      lineByOffsetStart: lineIndex.starts,
      lineByOffsetEnd: lineIndex.ends,
      lineNumbers: lineIndex.lineNumbers,
      lineLabels: lineIndex.labels,
      lineComments: lineIndex.comments,
      lineSpanKinds: lineIndex.spanKinds,
      bytes: map.bytes,
      origin,
    },
  };
}

function isFullWidthArm64PreservedReg(regName: string, memWidth: number): boolean {
  if (regName.startsWith("x")) {
    return memWidth === 8;
  }
  if (regName.startsWith("q")) {
    return memWidth === 16;
  }
  if (regName.startsWith("d") && memWidth === 8) {
    const idx = parseInt(regName.slice(1), 10);
    return idx >= 8 && idx <= 15;
  }
  return false;
}

function stackSaveRegsOf(arch: ArchDescriptor, insn: DecodedInsn): string[] {
  const out: string[] = [];
  if (arch.id === "linux-aarch64") {
    if (
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.kind === "write" &&
      (insn.memAccess[0]!.base === "sp" || insn.memAccess[0]!.base === "x29")
    ) {
      const width = insn.memAccess[0]!.width;
      if (insn.srcReg !== null && isFullWidthArm64PreservedReg(insn.srcReg, width)) {
        out.push(archNormalizeReg(arch, insn.srcReg));
      }
      if (
        insn.srcReg2 !== null &&
        insn.opName === "stp" &&
        isFullWidthArm64PreservedReg(insn.srcReg2, width)
      ) {
        out.push(archNormalizeReg(arch, insn.srcReg2));
      }
    }
    return out;
  }
  if (arch.id === "linux-x86_64") {
    if (
      insn.opName === "push" &&
      insn.opWidth === 64 &&
      insn.memAccess.length === 1 &&
      insn.readsRegs.length === 1
    ) {
      const pushed = archNormalizeReg(arch, insn.readsRegs[0] as string);
      if (pushed !== "rsp") {
        out.push(pushed);
      }
    } else if (
      insn.opName === "mov" &&
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.kind === "write" &&
      (insn.memAccess[0]!.base === "rsp" || insn.memAccess[0]!.base === "rbp") &&
      insn.srcReg !== null &&
      insn.memAccess[0]!.width === 8
    ) {
      out.push(archNormalizeReg(arch, insn.srcReg));
    }
  }
  return out;
}

function stackRestoreRegsOf(arch: ArchDescriptor, insn: DecodedInsn): string[] {
  const out: string[] = [];
  if (arch.id === "linux-aarch64") {
    if (
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.kind === "read" &&
      (insn.memAccess[0]!.base === "sp" || insn.memAccess[0]!.base === "x29")
    ) {
      const width = insn.memAccess[0]!.width;
      if (insn.dstReg !== null && isFullWidthArm64PreservedReg(insn.dstReg, width)) {
        out.push(archNormalizeReg(arch, insn.dstReg));
      }
      if (
        insn.srcReg2 !== null &&
        insn.opName === "ldp" &&
        isFullWidthArm64PreservedReg(insn.srcReg2, width)
      ) {
        out.push(archNormalizeReg(arch, insn.srcReg2));
      }
    }
    return out;
  }
  if (arch.id === "linux-x86_64") {
    if (
      insn.opName === "pop" &&
      insn.dstReg !== null &&
      insn.opWidth === 64 &&
      insn.memAccess.length === 1
    ) {
      const popped = archNormalizeReg(arch, insn.dstReg);
      if (popped !== "rsp") {
        out.push(popped);
      }
    } else if (
      insn.opName === "mov" &&
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.kind === "read" &&
      (insn.memAccess[0]!.base === "rsp" || insn.memAccess[0]!.base === "rbp") &&
      insn.dstReg !== null &&
      insn.memAccess[0]!.width === 8
    ) {
      out.push(archNormalizeReg(arch, insn.dstReg));
    }
  }
  return out;
}

/**
 * Computes registers saved at full width on entry to the stack before their first write and
 * restored from the stack before every `ret` and tail-call exit in the routine.
 */
function computePreservedStackRegs(
  arch: ArchDescriptor,
  records: readonly NativeInsnRecord[],
  startRec: number,
  endRec: number,
  bbLeaders: ReadonlySet<number>,
  entryOffsetToRoutineIdx: ReadonlyMap<number, number>,
  routineIdx: number,
): Set<string> {
  const savedOnEntry = new Set<string>();
  const writtenBeforeSave = new Set<string>();
  for (let i = startRec; i < endRec; i++) {
    const rec = records[i] as NativeInsnRecord;
    if (i > startRec && bbLeaders.has(rec.absOffset)) {
      break;
    }
    const insn = rec.insn;
    const saved = stackSaveRegsOf(arch, insn);
    for (let k = 0; k < saved.length; k++) {
      const reg = saved[k] as string;
      if (reg !== arch.stackReg && reg !== "xzr" && !writtenBeforeSave.has(reg)) {
        savedOnEntry.add(reg);
      }
    }
    for (let k = 0; k < insn.writesRegs.length; k++) {
      const w = archNormalizeReg(arch, insn.writesRegs[k] as string);
      if (w !== arch.stackReg && w !== "xzr") {
        writtenBeforeSave.add(w);
      }
    }
    if (insn.branchKind !== null || insn.terminates) {
      break;
    }
  }
  if (savedOnEntry.size === 0) {
    return new Set<string>();
  }

  let preserved: Set<string> | null = null;
  for (let i = startRec; i < endRec; i++) {
    const rec = records[i] as NativeInsnRecord;
    const isTailExit =
      (rec.insn.branchKind === "jmp" || rec.insn.branchKind === "jcc") &&
      rec.absBranchTarget !== null &&
      entryOffsetToRoutineIdx.get(rec.absBranchTarget) !== undefined &&
      entryOffsetToRoutineIdx.get(rec.absBranchTarget) !== routineIdx;
    if (rec.insn.opClass !== "ret" && !isTailExit) {
      continue;
    }
    const restoredHere = new Set<string>();
    const writtenAfter = new Set<string>();
    for (let j = i - 1; j >= startRec; j--) {
      const prev = records[j] as NativeInsnRecord;
      if (prev.insn.branchKind !== null || prev.insn.terminates) {
        break;
      }
      const restored = stackRestoreRegsOf(arch, prev.insn);
      for (let k = 0; k < restored.length; k++) {
        const reg = restored[k] as string;
        if (!writtenAfter.has(reg)) {
          restoredHere.add(reg);
        }
      }
      for (let k = 0; k < prev.insn.writesRegs.length; k++) {
        const w = archNormalizeReg(arch, prev.insn.writesRegs[k] as string);
        if (restored.indexOf(w) < 0 && w !== arch.stackReg && w !== "xzr") {
          writtenAfter.add(w);
        }
      }
      if (bbLeaders.has(prev.absOffset)) {
        break;
      }
    }
    if (preserved === null) {
      preserved = new Set<string>();
      for (const reg of savedOnEntry) {
        if (restoredHere.has(reg)) {
          preserved.add(reg);
        }
      }
    } else {
      for (const reg of Array.from(preserved)) {
        if (!restoredHere.has(reg)) {
          preserved.delete(reg);
        }
      }
    }
  }
  return preserved ?? new Set<string>();
}

function updateSyscallConst(
  arch: ArchDescriptor,
  syscallReg: string,
  insn: DecodedInsn,
  insnWrites: readonly string[],
  current: number | null,
): number | null {
  if (insnWrites.indexOf(syscallReg) < 0) {
    return current;
  }
  const dstNorm = insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : null;
  if (dstNorm !== syscallReg) {
    return null;
  }
  if (arch.id === "linux-x86_64") {
    if (
      insn.opName === "mov" &&
      insn.immediate !== null &&
      insn.srcReg === null &&
      insn.memAccess.length === 0
    ) {
      return insn.immediate >= 0 ? insn.immediate : null;
    }
    if (
      (insn.opName === "xor" || insn.opName === "sub") &&
      insn.srcReg !== null &&
      archNormalizeReg(arch, insn.srcReg) === syscallReg &&
      insn.memAccess.length === 0
    ) {
      return 0;
    }
    return null;
  }
  if (arch.id === "linux-aarch64") {
    if (
      (insn.opName === "movz" || insn.opName === "mov") &&
      insn.immediate !== null &&
      insn.srcReg === null &&
      insn.memAccess.length === 0
    ) {
      return insn.immediate >= 0 ? insn.immediate : null;
    }
    return null;
  }
  return null;
}

function isWasmMemRead(insn: WasmInsn): boolean {
  const mn = insn.mnemonic;
  if (mn.indexOf(".load") >= 0) return true;
  if (mn.indexOf(".atomic.rmw") >= 0) return true;
  if (
    mn === "memory.size" ||
    mn === "memory.copy" ||
    mn === "memory.atomic.notify" ||
    mn === "memory.atomic.wait32" ||
    mn === "memory.atomic.wait64"
  ) {
    return true;
  }
  return false;
}

function isWasmMemWrite(insn: WasmInsn): boolean {
  const mn = insn.mnemonic;
  if (mn.indexOf(".store") >= 0) return true;
  if (mn.indexOf(".atomic.rmw") >= 0) return true;
  if (
    mn === "memory.grow" ||
    mn === "memory.fill" ||
    mn === "memory.copy" ||
    mn === "memory.init"
  ) {
    return true;
  }
  return false;
}

function extractWasmCommentName(sourceLines: readonly string[], startLine: number): string | null {
  const scanFrom = startLine - 2;
  const scanTo = startLine - 4 >= 0 ? startLine - 4 : 0;
  for (let idx = scanFrom; idx >= scanTo && idx >= 0; idx--) {
    const raw = (sourceLines[idx] as string).trim();
    if (raw.startsWith(";") === false && raw.startsWith("#") === false) {
      if (raw.length > 0) break;
      continue;
    }
    const match = /Func\s+\d+:\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(raw);
    if (match !== null && match[1] !== undefined) {
      return match[1];
    }
  }
  return null;
}

type HexIndexWasmTarget = "wasm32" | "wasm64" | "wasm32-threads" | "wasm64-threads";

function analyzeWasmModuleHex(
  map: ByteSourceMap,
  lineIndex: ByteLineIndex,
  base: number | null,
  mod: WasmDecodedModule,
  target: HexIndexWasmTarget,
): AnalyzeResult {
  const origin = resolveOrigin(map, base);

  // Collect imported functions.
  const importedFuncs: { fullName: string; isWasi: boolean }[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "func") {
      const isWasi =
        imp.module === "wasi_snapshot_preview1" || imp.module === "wasi_unstable";
      importedFuncs.push({
        fullName: imp.module + "." + imp.name,
        isWasi,
      });
    }
  }
  const importedFuncCount = importedFuncs.length;

  // Map global function index -> export names.
  const exportsByFunc = new Map<number, string[]>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "func") {
      const list = exportsByFunc.get(exp.index);
      if (list === undefined) {
        exportsByFunc.set(exp.index, [exp.name]);
      } else {
        list.push(exp.name);
      }
    }
  }

  // Resolve routine names for all defined code bodies.
  const routineNames: string[] = [];
  const usedNames = new Map<string, number>();
  const globalIdxToRoutineIdx = new Map<number, number>();

  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i] as WasmDecodedCodeBody;
    const globalFuncIdx = importedFuncCount + body.funcIndex;
    const expList = exportsByFunc.get(globalFuncIdx) ?? [];
    const startLine = lineForByteOffset(lineIndex, body.sizeOffset);
    const labelAtSize = lineIndex.labelsAtOffset.get(body.sizeOffset);
    const labelAtInsns = lineIndex.labelsAtOffset.get(body.instructionsOffset);

    let baseName: string;
    if (expList.length > 0) {
      baseName = expList[0] as string;
    } else if (labelAtSize !== undefined && labelAtSize.length > 0) {
      baseName = (labelAtSize[0] as { label: string; line: number }).label;
    } else if (labelAtInsns !== undefined && labelAtInsns.length > 0) {
      baseName = (labelAtInsns[0] as { label: string; line: number }).label;
    } else {
      const commentName = extractWasmCommentName(map.sourceLines, startLine);
      baseName = commentName !== null ? commentName : "func_" + String(globalFuncIdx);
    }

    const prevCount = usedNames.get(baseName);
    let finalName = baseName;
    if (prevCount !== undefined) {
      finalName = baseName + "_" + String(globalFuncIdx);
      usedNames.set(baseName, prevCount + 1);
    } else {
      usedNames.set(baseName, 1);
    }
    routineNames.push(finalName);
    globalIdxToRoutineIdx.set(globalFuncIdx, i);
  }

  const callersSets: Set<string>[] = [];
  const calleesSets: Set<string>[] = [];
  for (let i = 0; i < mod.codes.length; i++) {
    callersSets.push(new Set<string>());
    calleesSets.push(new Set<string>());
  }

  const tokenPrefix = buildLineTokenPrefixSums(map.sourceLines);
  const instructions: IndexedInstruction[] = [];
  const routines: RoutineEntry[] = [];
  let codeBytes = 0;

  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i] as WasmDecodedCodeBody;
    const globalFuncIdx = importedFuncCount + body.funcIndex;
    const name = routineNames[i] as string;
    const expList = exportsByFunc.get(globalFuncIdx) ?? [];

    const bodyStartAbs = body.sizeOffset;
    const bodyEndAbs = body.bodyOffset + body.bodySize;
    codeBytes += bodyEndAbs - bodyStartAbs;

    let startLine = lineForByteOffset(lineIndex, bodyStartAbs);
    const labelDefs = lineIndex.labelsAtOffset.get(bodyStartAbs);
    if (labelDefs !== undefined && labelDefs.length > 0) {
      const lblLine = (labelDefs[0] as { label: string; line: number }).line;
      if (lblLine < startLine) startLine = lblLine;
    }
    const endLine = lineForByteOffset(lineIndex, bodyEndAbs > bodyStartAbs ? bodyEndAbs - 1 : bodyStartAbs);

    let declaredLocals = 0;
    for (let l = 0; l < body.locals.length; l++) {
      declaredLocals += (body.locals[l] as { count: number }).count;
    }

    const regsRead: string[] = [];
    const regsWritten: string[] = [];
    const memBases: string[] = [];
    const syscalls: SyscallTouch[] = [];
    const internalLabels: string[] = [];
    const internalLabelSet = new Set<string>();
    let readCount = 0;
    let writeCount = 0;

    for (let k = 0; k < body.insns.length; k++) {
      const insn = body.insns[k] as WasmInsn;
      const absOffset = insn.offset;
      const insnLine = lineForByteOffset(lineIndex, absOffset);

      if (absOffset !== bodyStartAbs) {
        const lbls = lineIndex.labelsAtOffset.get(absOffset);
        if (lbls !== undefined) {
          for (let li = 0; li < lbls.length; li++) {
            const lbl = (lbls[li] as { label: string; line: number }).label;
            if (!internalLabelSet.has(lbl)) {
              internalLabelSet.add(lbl);
              internalLabels.push(lbl);
            }
          }
        }
      }

      const insnReads: string[] = [];
      const insnWrites: string[] = [];
      if (insn.mnemonic === "local.get" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(regsRead, key);
      } else if (insn.mnemonic === "local.set" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnWrites, key);
        addUnique(regsWritten, key);
      } else if (insn.mnemonic === "local.tee" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(insnWrites, key);
        addUnique(regsRead, key);
        addUnique(regsWritten, key);
      } else if (insn.mnemonic === "global.get" && insn.imm.kind === "u32") {
        const key = "global." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(regsRead, key);
      } else if (insn.mnemonic === "global.set" && insn.imm.kind === "u32") {
        const key = "global." + String(insn.imm.value);
        addUnique(insnWrites, key);
        addUnique(regsWritten, key);
      }

      let insnMemReads = 0;
      let insnMemWrites = 0;
      const insnMemBases: string[] = [];
      if (isWasmMemRead(insn)) {
        readCount += 1;
        insnMemReads = 1;
        addUnique(memBases, "memory.0");
        addUnique(insnMemBases, "memory.0");
      }
      if (isWasmMemWrite(insn)) {
        writeCount += 1;
        insnMemWrites = 1;
        addUnique(memBases, "memory.0");
        addUnique(insnMemBases, "memory.0");
      }

      let isCall = false;
      let syscallNumber: number | null = null;
      let syscallName: string | null = null;
      if ((insn.opcode === 0x10 || insn.opcode === 0x12) && insn.imm.kind === "u32") {
        isCall = true;
        const targetFuncIdx = insn.imm.value;
        if (targetFuncIdx < importedFuncCount) {
          const imp = importedFuncs[targetFuncIdx]!;
          (calleesSets[i] as Set<string>).add(imp.fullName);
          if (imp.isWasi) {
            syscallNumber = targetFuncIdx;
            syscallName = imp.fullName;
            syscalls.push({
              offset: origin + absOffset,
              line: insnLine,
              instruction: insn.mnemonic,
              number: targetFuncIdx,
              name: imp.fullName,
            });
          }
        } else {
          const targetRoutineIdx = globalIdxToRoutineIdx.get(targetFuncIdx);
          if (targetRoutineIdx !== undefined) {
            const targetName = routineNames[targetRoutineIdx] as string;
            (calleesSets[i] as Set<string>).add(targetName);
            (callersSets[targetRoutineIdx] as Set<string>).add(name);
          } else {
            (calleesSets[i] as Set<string>).add("func_" + String(targetFuncIdx));
          }
        }
      } else if (insn.opcode === 0x11 || insn.opcode === 0x13) {
        isCall = true;
        (calleesSets[i] as Set<string>).add("indirect");
      }

      instructions.push({
        offset: origin + absOffset,
        fileOffset: absOffset,
        length: insn.length,
        line: insnLine,
        mnemonic: insn.mnemonic,
        disasm: formatWasmDisasm(insn),
        opClass: insn.category,
        bytesHex: insn.bytesHex,
        routineName: name,
        routineIndex: i,
        readsRegs: insnReads,
        writesRegs: insnWrites,
        stackDelta: 0,
        memReads: insnMemReads,
        memWrites: insnMemWrites,
        memBases: insnMemBases,
        ripRelative: false,
        isCall,
        isTailTarget: false,
        branchTarget: null,
        syscallNumber,
        syscallName,
      });
    }

    const sortedRead = sortedUnique(regsRead);
    const sortedWritten = sortedUnique(regsWritten);
    const routineTokens = rangeTokensFromPrefix(tokenPrefix, startLine - 1, endLine);
    const routineChars = rangeCharsFromPrefix(tokenPrefix, startLine - 1, endLine);

    routines.push({
      name,
      funcIndex: globalFuncIdx,
      exports: [...expList],
      span: {
        startLine,
        endLine,
        startOffset: origin + bodyStartAbs,
        endOffset: origin + bodyEndAbs,
        bytes: bodyEndAbs - bodyStartAbs,
        instructions: body.insns.length,
      },
      tokens: routineTokens,
      chars: routineChars,
      callers: [],
      callees: [],
      registers: {
        read: sortedRead,
        written: sortedWritten,
        clobbers: [],
      },
      stack: {
        touched: body.insns.length > 0 || declaredLocals > 0,
        minDelta: 0,
        maxDelta: 0,
        netDelta: 0,
        usesFrame: declaredLocals > 0,
      },
      memory: {
        reads: readCount > 0,
        writes: writeCount > 0,
        readCount,
        writeCount,
        bases: sortedUnique(memBases),
        ripRelative: false,
      },
      syscalls,
      internalLabels,
    });
  }

  for (let i = 0; i < routines.length; i++) {
    const entry = routines[i] as RoutineEntry;
    entry.callers = sortedFromSet(callersSets[i] as Set<string>);
    entry.callees = sortedFromSet(calleesSets[i] as Set<string>);
  }

  const totalTokens = rangeTokensFromPrefix(tokenPrefix, 0, map.sourceLines.length);
  const totalChars = rangeCharsFromPrefix(tokenPrefix, 0, map.sourceLines.length);

  return {
    ok: true,
    analyzed: {
      summary: {
        file: map.file,
        target,
        base: origin,
        basePinned: base !== null,
        totalLines: map.sourceLines.length,
        totalBytes: map.bytes.length,
        totalChars,
        totalTokens,
        codeBytes,
        dataBytes: map.bytes.length - codeBytes,
        routineCount: routines.length,
        routines,
      },
      instructions,
      sourceLines: map.sourceLines,
      lineByOffsetStart: lineIndex.starts,
      lineByOffsetEnd: lineIndex.ends,
      lineNumbers: lineIndex.lineNumbers,
      lineLabels: lineIndex.labels,
      lineComments: lineIndex.comments,
      lineSpanKinds: lineIndex.spanKinds,
      bytes: map.bytes,
      origin,
    },
  };
}

function analyzeWasmHex(
  map: ByteSourceMap,
  base: number | null,
  target: HexIndexWasmTarget,
  features?: WasmFeatureSet,
): AnalyzeResult {
  const origin = resolveOrigin(map, base);
  const lineIndex = buildByteLineIndex(map);
  const memory64 = target === "wasm64" || target === "wasm64-threads";
  const threads = target === "wasm32-threads" || target === "wasm64-threads";
  const normFeatures = normalizeWasmFeatures(features);

  if (hasWasmHeader(map.bytes)) {
    const decoded = decodeWasmModule(map.bytes, { simd: true, memory64, threads, features: normFeatures });
    if (decoded.ok === false) {
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: lineForByteOffset(lineIndex, decoded.offset),
        offset: origin + decoded.offset,
      };
    }
    const checked = crossCheckWasmModule(map.bytes, decoded.module, { simd: true, memory64, threads, features: normFeatures });
    if (checked.ok === false) {
      const firstOff =
        checked.disagreements.length > 0
          ? (checked.disagreements[0] as { offset: number }).offset
          : 0;
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        line: lineForByteOffset(lineIndex, firstOff),
        offset: origin + firstOff,
      };
    }
    return analyzeWasmModuleHex(map, lineIndex, base, decoded.module, target);
  }

  // Standalone wasm instruction stream (one routine per code span).
  const spans = extractCodeSpans(map, null);
  const tokenPrefix = buildLineTokenPrefixSums(map.sourceLines);
  const instructions: IndexedInstruction[] = [];
  const routines: RoutineEntry[] = [];
  let codeBytes = 0;

  for (let s = 0; s < spans.length; s++) {
    const span = spans[s]!;
    const spanBytes = map.bytes.slice(span.startByte, span.endByte);
    codeBytes += spanBytes.length;

    const decoded = decodeWasmInstructions(spanBytes, { simd: true, memory64, threads, features: normFeatures, requireEnd: false });
    if (decoded.ok === false) {
      const failAbs = span.startByte + decoded.offset;
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: lineForByteOffset(lineIndex, failAbs),
        offset: origin + failAbs,
      };
    }
    const checked = crossCheckWasmInstructions(spanBytes, decoded.insns, {
      simd: true,
      memory64,
      threads,
      features: normFeatures,
      requireEnd: false,
    });
    if (checked.ok === false) {
      const firstOff =
        checked.disagreements.length > 0
          ? (checked.disagreements[0] as { offset: number }).offset
          : 0;
      const failAbs = span.startByte + firstOff;
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        line: lineForByteOffset(lineIndex, failAbs),
        offset: origin + failAbs,
      };
    }

    const labelDefs = lineIndex.labelsAtOffset.get(span.startByte);
    const name =
      labelDefs !== undefined && labelDefs.length > 0
        ? (labelDefs[0] as { label: string; line: number }).label
        : "func_" + String(s);
    let startLine = lineForByteOffset(lineIndex, span.startByte);
    if (labelDefs !== undefined && labelDefs.length > 0) {
      const lblLine = (labelDefs[0] as { label: string; line: number }).line;
      if (lblLine < startLine) startLine = lblLine;
    }
    const endLine = lineForByteOffset(
      lineIndex,
      span.endByte > span.startByte ? span.endByte - 1 : span.startByte,
    );

    const regsRead: string[] = [];
    const regsWritten: string[] = [];
    const callees: string[] = [];
    const memBases: string[] = [];
    const internalLabels: string[] = [];
    const internalLabelSet = new Set<string>();
    let readCount = 0;
    let writeCount = 0;

    for (let k = 0; k < decoded.insns.length; k++) {
      const insn = decoded.insns[k] as WasmInsn;
      const absOffset = span.startByte + insn.offset;
      const insnLine = lineForByteOffset(lineIndex, absOffset);

      if (absOffset !== span.startByte) {
        const lbls = lineIndex.labelsAtOffset.get(absOffset);
        if (lbls !== undefined) {
          for (let li = 0; li < lbls.length; li++) {
            const lbl = (lbls[li] as { label: string; line: number }).label;
            if (!internalLabelSet.has(lbl)) {
              internalLabelSet.add(lbl);
              internalLabels.push(lbl);
            }
          }
        }
      }

      const insnReads: string[] = [];
      const insnWrites: string[] = [];
      if (insn.mnemonic === "local.get" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(regsRead, key);
      } else if (insn.mnemonic === "local.set" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnWrites, key);
        addUnique(regsWritten, key);
      } else if (insn.mnemonic === "local.tee" && insn.imm.kind === "u32") {
        const key = "local." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(insnWrites, key);
        addUnique(regsRead, key);
        addUnique(regsWritten, key);
      } else if (insn.mnemonic === "global.get" && insn.imm.kind === "u32") {
        const key = "global." + String(insn.imm.value);
        addUnique(insnReads, key);
        addUnique(regsRead, key);
      } else if (insn.mnemonic === "global.set" && insn.imm.kind === "u32") {
        const key = "global." + String(insn.imm.value);
        addUnique(insnWrites, key);
        addUnique(regsWritten, key);
      }

      let insnMemReads = 0;
      let insnMemWrites = 0;
      const insnMemBases: string[] = [];
      if (isWasmMemRead(insn)) {
        readCount += 1;
        insnMemReads = 1;
        addUnique(memBases, "memory.0");
        addUnique(insnMemBases, "memory.0");
      }
      if (isWasmMemWrite(insn)) {
        writeCount += 1;
        insnMemWrites = 1;
        addUnique(memBases, "memory.0");
        addUnique(insnMemBases, "memory.0");
      }

      let isCall = false;
      if ((insn.opcode === 0x10 || insn.opcode === 0x12) && insn.imm.kind === "u32") {
        isCall = true;
        addUnique(callees, "func_" + String(insn.imm.value));
      } else if (insn.opcode === 0x11 || insn.opcode === 0x13) {
        isCall = true;
        addUnique(callees, "indirect");
      }

      instructions.push({
        offset: origin + absOffset,
        fileOffset: absOffset,
        length: insn.length,
        line: insnLine,
        mnemonic: insn.mnemonic,
        disasm: formatWasmDisasm(insn),
        opClass: insn.category,
        bytesHex: insn.bytesHex,
        routineName: name,
        routineIndex: routines.length,
        readsRegs: insnReads,
        writesRegs: insnWrites,
        stackDelta: 0,
        memReads: insnMemReads,
        memWrites: insnMemWrites,
        memBases: insnMemBases,
        ripRelative: false,
        isCall,
        isTailTarget: false,
        branchTarget: null,
        syscallNumber: null,
        syscallName: null,
      });
    }

    const sortedRead = sortedUnique(regsRead);
    const sortedWritten = sortedUnique(regsWritten);
    const routineTokens = rangeTokensFromPrefix(tokenPrefix, startLine - 1, endLine);
    const routineChars = rangeCharsFromPrefix(tokenPrefix, startLine - 1, endLine);

    routines.push({
      name,
      funcIndex: s,
      exports: [],
      span: {
        startLine,
        endLine,
        startOffset: origin + span.startByte,
        endOffset: origin + span.endByte,
        bytes: span.endByte - span.startByte,
        instructions: decoded.insns.length,
      },
      tokens: routineTokens,
      chars: routineChars,
      callers: [],
      callees: sortedUnique(callees),
      registers: {
        read: sortedRead,
        written: sortedWritten,
        clobbers: [],
      },
      stack: {
        touched: decoded.insns.length > 0,
        minDelta: 0,
        maxDelta: 0,
        netDelta: 0,
        usesFrame: false,
      },
      memory: {
        reads: readCount > 0,
        writes: writeCount > 0,
        readCount,
        writeCount,
        bases: sortedUnique(memBases),
        ripRelative: false,
      },
      syscalls: [],
      internalLabels,
    });
  }

  const totalTokens = rangeTokensFromPrefix(tokenPrefix, 0, map.sourceLines.length);
  const totalChars = rangeCharsFromPrefix(tokenPrefix, 0, map.sourceLines.length);

  return {
    ok: true,
    analyzed: {
      summary: {
        file: map.file,
        target,
        base: origin,
        basePinned: base !== null,
        totalLines: map.sourceLines.length,
        totalBytes: map.bytes.length,
        totalChars,
        totalTokens,
        codeBytes,
        dataBytes: map.bytes.length - codeBytes,
        routineCount: routines.length,
        routines,
      },
      instructions,
      sourceLines: map.sourceLines,
      lineByOffsetStart: lineIndex.starts,
      lineByOffsetEnd: lineIndex.ends,
      lineNumbers: lineIndex.lineNumbers,
      lineLabels: lineIndex.labels,
      lineComments: lineIndex.comments,
      lineSpanKinds: lineIndex.spanKinds,
      bytes: map.bytes,
      origin,
    },
  };
}

/**
 * Parses, decodes, cross-checks, and indexes a `.hex` source string for `target`.
 */
export function analyzeHexText(
  text: string,
  file: string,
  target: HexIndexArchId,
  base: number | null = null,
  maxClobberSteps: number = MAX_CLOBBER_PROPAGATION_STEPS,
  wasmFeatures?: WasmFeatureSet,
): AnalyzeResult {
  const parsed = parseHexSource(text, file);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: parsed.error.code,
      message: parsed.error.message,
      line: parsed.error.line > 0 ? parsed.error.line : null,
      offset: null,
    };
  }
  if (
    target === "wasm32" ||
    target === "wasm64" ||
    target === "wasm32-threads" ||
    target === "wasm64-threads"
  ) {
    return analyzeWasmHex(parsed.map, base, target, wasmFeatures);
  }
  const arch = archById(target);
  if (arch === null) {
    return {
      ok: false,
      code: "unsupported-target",
      message: `unsupported target "${target}"`,
      line: null,
      offset: null,
    };
  }
  return analyzeNativeHex(parsed.map, arch, base, maxClobberSteps);
}

/** Helper to find the enclosing routine name for a given 1-based line number (binary search). */
export function routineNameForLine(routines: readonly RoutineEntry[], line: number): string | null {
  let lo = 0;
  let hi = routines.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = routines[mid] as RoutineEntry;
    if (line < r.span.startLine) {
      hi = mid - 1;
    } else if (line > r.span.endLine) {
      lo = mid + 1;
    } else {
      return r.name;
    }
  }
  return null;
}

/** Helper to find the enclosing routine name for an origin-adjusted byte offset. */
export function routineNameForOffset(
  routines: readonly RoutineEntry[],
  offset: number,
): string | null {
  let lo = 0;
  let hi = routines.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = routines[mid] as RoutineEntry;
    if (offset < r.span.startOffset) {
      hi = mid - 1;
    } else if (offset >= r.span.endOffset) {
      lo = mid + 1;
    } else {
      return r.name;
    }
  }
  return null;
}

export function findByteLineIdxFromAnalyzed(
  starts: readonly number[],
  ends: readonly number[],
  fileOffset: number,
): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = starts[mid] as number;
    const e = ends[mid] as number;
    if (fileOffset < s) {
      hi = mid - 1;
    } else if (fileOffset >= e) {
      lo = mid + 1;
    } else {
      return mid;
    }
  }
  return -1;
}

export { findByteLineIdx };
