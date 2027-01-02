/**
 * Worker-thread entrypoint for parallel read-only verification (`src/verify/parallel-pool.ts`).
 *
 * Uses a strictly typed `SharedArrayBuffer` + `Atomics` protocol (zero `any`, zero `SC6107`)
 * so both Node 24 and `scriptc --strict` compile and run the exact same worker code.
 * Workers treat `inputSab` strictly read-only, copying each range slice into a local `number[]`
 * before verifying; the parent hashes `inputSab` before and after join to verify integrity.
 */
import { workerData } from "node:worker_threads";

import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { createCatalogSnapshotRegistry, resolveBundle } from "../catalog/place.ts";
import { validateContract } from "../catalog/schema.ts";
import { verifyCatalogBundle } from "../catalog/verify.ts";
import { verifyRangeWithWaivers } from "../audit/audit.ts";
import { profileForAbi } from "../project/project.ts";
import type { CallTarget } from "./calls.ts";
import type { JumpTableContext, RoDataRegion } from "./jump-tables.ts";
import type { AllowedRangeSyscalls } from "./syscalls.ts";

export type VerifyWorkerMode = "authored-ranges" | "catalog-bundles" | "placed-catalog";

export type VerifyWorkerData = {
  readonly mode: VerifyWorkerMode;
  readonly inputSab: SharedArrayBuffer;
  readonly ctrlSab: SharedArrayBuffer;
  readonly outSab: SharedArrayBuffer;
  readonly slot: number;
  readonly outOffset: number;
  readonly outCap: number;
  readonly taskJson: string;
};

const STATUS_OK = 1;
const STATUS_ERROR = 2;

function writeWorkerResponse(data: VerifyWorkerData, payload: string, ok: boolean): void {
  const ctrl = new Int32Array(data.ctrlSab);
  const outView = new Uint8Array(data.outSab, data.outOffset, data.outCap);
  const encoded = Buffer.from(payload, "utf8");
  if (ok && encoded.length <= data.outCap) {
    outView.set(encoded, 0);
    Atomics.store(ctrl, data.slot * 2 + 1, encoded.length);
    Atomics.store(ctrl, data.slot * 2, STATUS_OK);
  } else {
    Atomics.store(ctrl, data.slot * 2 + 1, 0);
    Atomics.store(ctrl, data.slot * 2, STATUS_ERROR);
  }
  Atomics.notify(ctrl, data.slot * 2, 1);
}

function runAuthoredRangesTask(data: VerifyWorkerData): void {
  const parsed = parseJson(data.taskJson);
  if (!parsed.ok) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const root = asObj(parsed.value);
  if (root === null) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const target = asString(objGet(root, "target"));
  const abi = asString(objGet(root, "abi"));
  const isPie = asBool(objGet(root, "isPie")) ?? false;
  const rangesArr = asArr(objGet(root, "ranges"));
  if (target === null || abi === null || rangesArr === null) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const arch = archById(target) ?? DEFAULT_ARCH;
  const profile = profileForAbi(abi, arch);
  if (profile === null) {
    writeWorkerResponse(data, "", false);
    return;
  }

  const inView = new Uint8Array(data.inputSab);

  // Reconstruct optional ELF read-only regions directly from `inputSab` slices.
  const roRegions: RoDataRegion[] = [];
  const roArr = asArr(objGet(root, "roRegions"));
  if (roArr !== null) {
    for (let i = 0; i < roArr.length; i++) {
      const roObj = asObj(roArr[i]!);
      if (roObj === null) {
        writeWorkerResponse(data, "", false);
        return;
      }
      const vaddr = asSafeInt(objGet(roObj, "vaddr"));
      const fileOffset = asSafeInt(objGet(roObj, "fileOffset"));
      const size = asSafeInt(objGet(roObj, "size"));
      if (vaddr === null || fileOffset === null || size === null || fileOffset < 0 || size < 0 || fileOffset + size > inView.length) {
        writeWorkerResponse(data, "", false);
        return;
      }
      const sliceBytes: number[] = new Array<number>(size);
      for (let b = 0; b < size; b++) {
        sliceBytes[b] = inView[fileOffset + b] as number;
      }
      roRegions.push({ va: vaddr, bytes: sliceBytes });
    }
  }

  // Reconstruct optional verified call targets from validated contract JSON.
  const callTargets: CallTarget[] = [];
  const targetsArr = asArr(objGet(root, "callTargets"));
  if (targetsArr !== null) {
    for (let i = 0; i < targetsArr.length; i++) {
      const tObj = asObj(targetsArr[i]!);
      if (tObj === null) {
        writeWorkerResponse(data, "", false);
        return;
      }
      const rangeId = asString(objGet(tObj, "rangeId"));
      const entryVa = asSafeInt(objGet(tObj, "entryVa"));
      const allowedArr = asArr(objGet(tObj, "allowedOffsets"));
      const calleesArr = asArr(objGet(tObj, "callees"));
      const contractVal = objGet(tObj, "contract");
      if (rangeId === null || entryVa === null || contractVal === null) {
        writeWorkerResponse(data, "", false);
        return;
      }
      const validated = validateContract(contractVal);
      if (!validated.ok) {
        writeWorkerResponse(data, "", false);
        return;
      }
      const allowedOffsets: number[] = [];
      if (allowedArr !== null) {
        for (let k = 0; k < allowedArr.length; k++) {
          const n = asSafeInt(allowedArr[k]!);
          if (n !== null) allowedOffsets.push(n);
        }
      }
      const callees: string[] = [];
      if (calleesArr !== null) {
        for (let k = 0; k < calleesArr.length; k++) {
          const s = asString(calleesArr[k]!);
          if (s !== null) callees.push(s);
        }
      }
      const fkArr = asArr(objGet(tObj, "verifiedFormKeys"));
      let verifiedFormKeys: string[] | undefined = undefined;
      if (fkArr !== null) {
        verifiedFormKeys = [];
        for (let k = 0; k < fkArr.length; k++) {
          const s = asString(fkArr[k]!);
          if (s !== null) verifiedFormKeys.push(s);
        }
      }
      callTargets.push({
        rangeId,
        entryVa,
        allowedOffsets,
        contract: validated.value,
        callees,
        ...(verifiedFormKeys !== undefined ? { verifiedFormKeys } : {}),
      });
    }
  }

  const parts: string[] = [];
  for (let i = 0; i < rangesArr.length; i++) {
    const rObj = asObj(rangesArr[i]!);
    if (rObj === null) {
      writeWorkerResponse(data, "", false);
      return;
    }
    const rangeId = asString(objGet(rObj, "rangeId"));
    const fileOffset = asSafeInt(objGet(rObj, "fileOffset"));
    const usedLength = asSafeInt(objGet(rObj, "usedLength"));
    const codeVa = asSafeInt(objGet(rObj, "codeVa"));
    const callerVaVal = asSafeInt(objGet(rObj, "callerVa"));
    if (rangeId === null || fileOffset === null || usedLength === null) {
      writeWorkerResponse(data, "", false);
      return;
    }
    if (fileOffset < 0 || usedLength < 0 || fileOffset + usedLength > inView.length) {
      writeWorkerResponse(data, "", false);
      return;
    }
    const bytes: number[] = new Array<number>(usedLength);
    for (let b = 0; b < usedLength; b++) {
      bytes[b] = inView[fileOffset + b] as number;
    }

    let allowedSyscalls: AllowedRangeSyscalls | null = null;
    const sysObj = asObj(objGet(rObj, "allowedSyscalls"));
    if (sysObj !== null) {
      const offsetsArr = asArr(objGet(sysObj, "offsets"));
      const termArr = asArr(objGet(sysObj, "terminatingOffsets"));
      const namesArr = asArr(objGet(sysObj, "names"));
      const offsets = new Set<number>();
      const terminatingOffsets = new Set<number>();
      const namesByOffset = new Map<number, string>();
      if (offsetsArr !== null) {
        for (let k = 0; k < offsetsArr.length; k++) {
          const n = asSafeInt(offsetsArr[k]!);
          if (n !== null) offsets.add(n);
        }
      }
      if (termArr !== null) {
        for (let k = 0; k < termArr.length; k++) {
          const n = asSafeInt(termArr[k]!);
          if (n !== null) terminatingOffsets.add(n);
        }
      }
      if (namesArr !== null) {
        for (let k = 0; k < namesArr.length; k++) {
          const pair = asArr(namesArr[k]!);
          if (pair !== null && pair.length === 2) {
            const off = asSafeInt(pair[0]!);
            const nm = asString(pair[1]!);
            if (off !== null && nm !== null) namesByOffset.set(off, nm);
          }
        }
      }
      allowedSyscalls = { offsets, terminatingOffsets, namesByOffset };
    }

    const effectiveCallerVa = callerVaVal !== null ? callerVaVal : fileOffset;
    const callCtx =
      callTargets.length > 0
        ? { callerRangeId: rangeId, callerVa: effectiveCallerVa, targets: callTargets }
        : null;
    const jumpTableCtx: JumpTableContext | null =
      codeVa !== null && roRegions.length > 0
        ? { codeVa, roRegions, isPie }
        : null;

    const scan = verifyRangeWithWaivers(
      rangeId,
      bytes,
      profile,
      callCtx,
      null,
      jumpTableCtx,
      allowedSyscalls,
      null,
    );
    const stackBytesPart =
      scan.facts !== undefined && scan.facts !== null
        ? ',"stackBytes":' + String(scan.facts.ownFrameBytes !== undefined ? scan.facts.ownFrameBytes : scan.facts.stackBytes)
        : "";
    parts.push(
      '{"rangeId":' + JSON.stringify(rangeId) +
      ',"ok":' + (scan.ok ? "true" : "false") +
      ',"code":' + JSON.stringify(scan.verdict.code) +
      ',"offset":' + (scan.verdict.offset === null ? "null" : String(scan.verdict.offset)) +
      ',"message":' + JSON.stringify(scan.verdict.message) +
      ',"bytes":' + String(bytes.length) +
      stackBytesPart + "}",
    );
  }

  writeWorkerResponse(data, '{"ok":true,"results":[' + parts.join(",") + "]}", true);
}

function runCatalogBundlesTask(data: VerifyWorkerData): void {
  const parsed = parseJson(data.taskJson);
  if (!parsed.ok) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const root = asObj(parsed.value);
  if (root === null) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const dirsArr = asArr(objGet(root, "dirs"));
  const runCases = asBool(objGet(root, "runCases")) ?? false;
  if (dirsArr === null) {
    writeWorkerResponse(data, "", false);
    return;
  }

  const parts: string[] = [];
  for (let i = 0; i < dirsArr.length; i++) {
    const dirPath = asString(dirsArr[i]!);
    if (dirPath === null) {
      writeWorkerResponse(data, "", false);
      return;
    }
    const report = verifyCatalogBundle(dirPath, runCases);
    parts.push(
      '{"dir":' + JSON.stringify(dirPath) +
      ',"ok":' + (report.ok ? "true" : "false") +
      ',"code":' + JSON.stringify(report.code) +
      ',"message":' + JSON.stringify(report.message) + "}",
    );
  }

  writeWorkerResponse(data, '{"ok":true,"results":[' + parts.join(",") + "]}", true);
}

function runPlacedCatalogTask(data: VerifyWorkerData): void {
  const parsed = parseJson(data.taskJson);
  if (!parsed.ok) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const root = asObj(parsed.value);
  if (root === null) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const catalogRootDir = asString(objGet(root, "catalogRoot"));
  const recordsArr = asArr(objGet(root, "records"));
  if (catalogRootDir === null || recordsArr === null) {
    writeWorkerResponse(data, "", false);
    return;
  }
  const reg = createCatalogSnapshotRegistry(catalogRootDir, null);
  const parts: string[] = [];
  for (let i = 0; i < recordsArr.length; i++) {
    const recObj = asObj(recordsArr[i]!);
    if (recObj === null) {
      writeWorkerResponse(data, "", false);
      return;
    }
    const id = asString(objGet(recObj, "id"));
    const version = asString(objGet(recObj, "version"));
    const bundleDigest = asString(objGet(recObj, "bundleDigest"));
    if (id === null || version === null || bundleDigest === null) {
      writeWorkerResponse(data, "", false);
      return;
    }
    const resolved = resolveBundle({ id, version, bundle_digest: bundleDigest }, reg);
    if (resolved.ok === false) {
      // Any refusal or trust warning triggers deterministic sequential replay on the parent thread.
      writeWorkerResponse(data, '{"ok":false,"code":"refusal"}', true);
      return;
    }
    const bytesHex = Buffer.from(resolved.bytes).toString("hex");
    parts.push(
      '{"dir":' + JSON.stringify(resolved.dir) +
      ',"id":' + JSON.stringify(resolved.id) +
      ',"version":' + JSON.stringify(resolved.version) +
      ',"bundle_digest":' + JSON.stringify(resolved.bundle_digest) +
      ',"summary":' + JSON.stringify(resolved.summary) +
      ',"contract":' + JSON.stringify(resolved.contract) +
      ',"bytesHex":' + JSON.stringify(bytesHex) + "}",
    );
  }
  writeWorkerResponse(data, '{"ok":true,"bundles":[' + parts.join(",") + "]}", true);
}

// `@types/node` types `worker_threads.workerData` as `any`; isolate the untyped read here.
function readWorkerData(): VerifyWorkerData | null { // scriptc-allow SC6107
  const raw = workerData as VerifyWorkerData | null | undefined;
  return raw === null || raw === undefined ? null : raw;
}

const data = readWorkerData();
if (data !== null) {
  try {
    if (data.mode === "authored-ranges") {
      runAuthoredRangesTask(data);
    } else if (data.mode === "catalog-bundles") {
      runCatalogBundlesTask(data);
    } else if (data.mode === "placed-catalog") {
      runPlacedCatalogTask(data);
    } else {
      writeWorkerResponse(data, "", false);
    }
  } catch {
    writeWorkerResponse(data, "", false);
  }
}
