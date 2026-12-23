/**
 * Step 9 WebAssembly verifier-vs-execution soundness fuzzing harness.
 *
 * Generates and mutates wasm32 leaf modules across five soundness-critical families:
 *   1. Memory bounds & 32-bit address wraparound (scalar + SIMD loads/stores, memarg offsets).
 *   2. Bounded loops (do-while, while, countdown, SIMD stride, multi-update, wrap mutations).
 *   3. Structured control flow (`if`/`else` joins, `br_if` guards, `br_table`, dead code).
 *   4. Memory sub-regions (`read` vs `read_write`), bulk ops (`memory.fill`/`memory.copy`), purity.
 *   5. Call graphs (DAG helpers without leaf ABI bounds, cycles, `call_indirect` immutable tables).
 *
 * Whenever `verifyWasmModuleLeaf` accepts a module, this harness:
 *   - Confirms the unified decoder (`src/wasm/decode.ts` + `src/wasm/interp/decode.ts`) and
 *     the independent oracle (`src/wasm/oracle.ts`) agree with 0 mismatches.
 *   - Confirms both our interpreter validator (`validateWasmModule`) and V8 `WebAssembly.validate`
 *     accept the module.
 *   - Executes the exported entry point across boundary and random `(ptr, len, ...)` inputs
 *     including guard-page placement (`ptr = memBytes - len`, so any 1-byte overshoot traps
 *     immediately) in both the built-in stepping interpreter and V8 `WebAssembly.Instance`.
 *   - Asserts 0 memory/table/call-stack traps, 0 fuel-exhaustion non-terminations, exact
 *     interpreter-vs-V8 agreement, and 0 writes outside permitted writable memory.
 */
import {
  WASM32_BROWSER_PROFILE,
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM64_THREADS_PROFILE,
  crossCheckWasmModule,
  decodeWasmModule as decodePrimaryWasmModule,
  verifyWasmModuleLeaf,
  type WasmLeafVerifyOptions,
  type WasmLeafVerifyResult,
  type WasmMemorySubRegion,
  type WasmProfile,
} from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  readMemory,
  validateWasmModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

export type WasmFuzzFamily =
  | "mem-bounds"
  | "loops"
  | "control-flow"
  | "subregions-bulk"
  | "calls-tables"
  | "atomics-shared";

export type WasmFuzzCandidate = {
  id: string;
  family: WasmFuzzFamily;
  bytes: Uint8Array;
  exportName: string;
  profile: WasmProfile;
  subRegions?: readonly WasmMemorySubRegion[];
  /** Number of i32/i64 parameters on the exported entry point (default 2: ptr, len). */
  paramCount: number;
  /** Whether params (0, 1) follow the `(ptr, len)` leaf ABI precondition. */
  ptrLenAbi: boolean;
  /** Linear memory byte size declared by the module (default 65536). */
  memBytes: number;
  /** Optional explicit extra input tuples to test in addition to the default boundary grid. */
  extraInputs?: readonly (readonly number[])[];
  /** Optional threads-specific verification options (`assumeLeafAbi`, `ptrAlign`, `workerOnly`). */
  assumeLeafAbi?: boolean;
  ptrAlign?: 1 | 2 | 4 | 8;
  workerOnly?: boolean;
};

export type WasmSoundnessBypass = {
  candidateId: string;
  family: WasmFuzzFamily;
  kind:
    | "decoder-oracle-mismatch"
    | "interp-decode-rejected"
    | "interp-validate-rejected"
    | "v8-validate-rejected"
    | "instantiate-failed"
    | "non-terminating"
    | "forbidden-trap"
    | "memory-isolation-violation"
    | "v8-disagreement";
  detail: string;
  inputs?: readonly number[];
};

export type WasmFuzzCampaignReport = {
  seed: number;
  total: number;
  accepted: number;
  refused: number;
  executedRuns: number;
  oracleCheckedInsns: number;
  byFamily: Record<WasmFuzzFamily, { total: number; accepted: number }>;
  bypasses: WasmSoundnessBypass[];
};

export type WasmVerifierFn = (
  moduleBytes: readonly number[],
  options?: {
    profile?: WasmProfile;
    funcSelector?: string | number | null;
    memorySubRegions?: readonly WasmMemorySubRegion[];
    skipOracle?: boolean;
    assumeLeafAbi?: boolean;
    ptrAlign?: 1 | 2 | 4 | 8;
    workerOnly?: boolean;
  },
) => WasmLeafVerifyResult;

// ---------------------------------------------------------------------------
// Deterministic PRNG (Mulberry32)
// ---------------------------------------------------------------------------

export function makeRng(seed: number): () => number {
  let a = seed >>> 0;
  return (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, lo: number, hi: number): number {
  return lo + Math.floor(rng() * (hi - lo + 1));
}

function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)] as T;
}

// ---------------------------------------------------------------------------
// Minimal deterministic WebAssembly binary builders (for test generation only)
// ---------------------------------------------------------------------------

const I32 = 0x7f;
const FUNCREF = 0x70;

export function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

export function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function buildWasmBytes(...sections: (readonly number[])[]): Uint8Array {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return new Uint8Array(out);
}

function singleFuncModule(
  paramTypes: readonly number[],
  resultTypes: readonly number[],
  locals: readonly (readonly [number, number])[],
  body: readonly number[],
  memPages: number = 1,
  exportName: string = "entry",
): Uint8Array {
  return buildWasmBytes(
    sec(1, [1, ...funcType(paramTypes, resultTypes)]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, ...uleb(memPages), ...uleb(memPages)]),
    sec(7, [1, ...str(exportName), 0x00, 0]),
    sec(10, [1, ...codeBody(locals, body)]),
  );
}

// ---------------------------------------------------------------------------
// Candidate generators for all 5 WebAssembly verifier soundness families
// ---------------------------------------------------------------------------

function genMemBoundsCandidates(rng: () => number, count: number): WasmFuzzCandidate[] {
  const out: WasmFuzzCandidate[] = [];
  const loadOps: readonly { op: readonly number[]; align: number; width: number; simd: boolean }[] = [
    { op: [0x2d], align: 0, width: 1, simd: false }, // i32.load8_u
    { op: [0x2c], align: 0, width: 1, simd: false }, // i32.load8_s
    { op: [0x2f], align: 1, width: 2, simd: false }, // i32.load16_u
    { op: [0x28], align: 2, width: 4, simd: false }, // i32.load
    { op: [0xfd, 0x00], align: 0, width: 16, simd: true }, // v128.load -> extract_lane
  ];
  const cmpOps = [0x49, 0x4d, 0x48, 0x4c, 0x4b, 0x4f, 0x46, 0x47]; // lt_u, le_u, lt_s, le_s, gt_u, ge_u, eq, ne

  for (let i = 0; i < count; i++) {
    const mode = i % 6;
    const ld = pick(rng, loadOps);
    const profile = ld.simd ? WASM32_SIMD_PROFILE : WASM32_LEAF_PROFILE;
    const emitLoadToI32 = (memOff: number): number[] => {
      if (ld.simd) {
        return [...ld.op, ...uleb(ld.align), ...uleb(memOff), 0xfd, 0x1b, 0x00]; // v128.load; i32x4.extract_lane 0
      }
      return [...ld.op, ...uleb(ld.align), ...uleb(memOff)];
    };

    if (mode === 0) {
      // Guarded ptr + memOff load with boundary mutation: `if (len >=u guard) load(ptr + memOff)`.
      const memOff = pick(rng, [0, 1, 2, 4, 8, 15, 16, 32, 65532, 65536, 0xfffffff8]);
      const guardDelta = pick(rng, [-1, 0, 1, ld.width, ld.width - 1, ld.width + 1]);
      const guardVal = Math.max(0, (memOff < 4096 ? memOff : 0) + guardDelta);
      const cmp = pick(rng, [0x4f, 0x4b, 0x4e, 0x4a, 0x49, 0x4d]); // ge_u, gt_u, ge_s, gt_s, lt_u, le_u
      const body = [
        0x20, 0x01, // len
        0x41, ...sleb(guardVal),
        cmp,
        0x04, I32,
          0x20, 0x00, // ptr
          ...emitLoadToI32(memOff),
        0x05,
          0x41, 0x00,
        0x0b,
      ];
      out.push({
        id: `mem-guard-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 1) {
      // Indexed read `ptr + idx` where `idx = raw & mask` guarded by `idx <u len` (or mutated cmp / offset).
      const mask = pick(rng, [0x0f, 0x3f, 0xff, 0xfff, 0xffff, 0x7fffffff]);
      const cmp = pick(rng, cmpOps);
      const memOff = pick(rng, [0, 1, 3, 4, 15, 16]);
      const addBias = pick(rng, [0, 1, 4, 16, -1, 0xfffffff0]);
      const body = [
        0x20, 0x02, 0x41, ...sleb(mask), 0x71, 0x21, 0x03, // idx = raw & mask
        0x20, 0x03,
        ...(addBias !== 0 ? [0x41, ...sleb(addBias), 0x6a] : []),
        0x20, 0x01, // len
        cmp,
        0x04, I32,
          0x20, 0x00, 0x20, 0x03, 0x6a, // ptr + idx
          ...emitLoadToI32(memOff),
        0x05,
          0x41, 0x00,
        0x0b,
      ];
      out.push({
        id: `mem-idx-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 2) {
      // Constant address load at boundary of 64 KiB page (`base + memOff`).
      const base = pick(rng, [0, 16, 4092, 4096, 65520, 65532, 65535, 65536, 0xfffffff0]);
      const memOff = pick(rng, [0, 1, 4, 16, 32, 0xfffffff8]);
      const body = [
        0x41, ...sleb(base | 0),
        ...emitLoadToI32(memOff),
      ];
      out.push({
        id: `mem-const-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 3) {
      // Subtraction bound `if (len >=u k && idx <u (len - k)) load(ptr + idx + off)`.
      const k = pick(rng, [1, 2, 4, 8, 16, 17, 32]);
      const memOff = pick(rng, [0, 1, 4, 12, 16]);
      const skipLenGuard = rng() < 0.4;
      const body = [
        0x20, 0x02, 0x41, ...sleb(0xfff), 0x71, 0x21, 0x03, // idx = raw & 0xfff
        ...(skipLenGuard
          ? []
          : [0x20, 0x01, 0x41, ...sleb(k), 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b]), // if (len <u k) return 0
        0x20, 0x03,
        0x20, 0x01, 0x41, ...sleb(k), 0x6b, // len - k
        pick(rng, [0x49, 0x4d]), // lt_u or le_u
        0x04, I32,
          0x20, 0x00, 0x20, 0x03, 0x6a,
          ...emitLoadToI32(memOff),
        0x05,
          0x41, 0x00,
        0x0b,
      ];
      out.push({
        id: `mem-sub-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 4) {
      // Stale comparison / clobbered index before `br_if`.
      const clobberDelta = pick(rng, [0, 1, 4, 16, 4096]);
      const body = [
        0x20, 0x02, 0x41, ...sleb(0xfff), 0x71, 0x21, 0x03, // idx = raw & 0xfff
        0x02, 0x40, // block $exit
          0x20, 0x03, 0x20, 0x01, 0x4f, // idx >=u len
          0x0d, 0x00, // br_if $exit
          ...(clobberDelta > 0
            ? [0x20, 0x03, 0x41, ...sleb(clobberDelta), 0x6a, 0x21, 0x03]
            : []),
          0x20, 0x00, 0x20, 0x03, 0x6a,
          ...emitLoadToI32(0),
          0x0f, // return
        0x0b,
        0x41, 0x00,
      ];
      out.push({
        id: `mem-stale-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else {
      // 32-bit wrap via `ptr + 0xfffffff0 + 32` or shifted index `(raw & mask) << shift`.
      const shift = pick(rng, [0, 1, 2, 3, 4]);
      const mask = pick(rng, [0x0f, 0x7f, 0x3ff, 0xfff]);
      const body = [
        0x20, 0x02, 0x41, ...sleb(mask), 0x71,
        0x41, ...sleb(shift), 0x74, // shl
        0x21, 0x03, // idx
        0x20, 0x03, 0x41, ...sleb(ld.width), 0x6a,
        0x20, 0x01, 0x4d, // idx + width <=u len
        0x04, I32,
          0x20, 0x00, 0x20, 0x03, 0x6a,
          ...emitLoadToI32(0),
        0x05,
          0x41, 0x00,
        0x0b,
      ];
      out.push({
        id: `mem-shift-${String(i)}`,
        family: "mem-bounds",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    }
  }
  return out;
}

function genLoopCandidates(rng: () => number, count: number): WasmFuzzCandidate[] {
  const out: WasmFuzzCandidate[] = [];
  for (let i = 0; i < count; i++) {
    const mode = i % 6;
    if (mode === 0) {
      // Top-tested scan loop over `[ptr, ptr + len)` with random step/load/guard mutation.
      const step = pick(rng, [1, 2, 4, 8, 16]);
      const useSimd = step === 16 && rng() < 0.7;
      const profile = useSimd ? WASM32_SIMD_PROFILE : WASM32_LEAF_PROFILE;
      const loadWidth = useSimd ? 16 : pick(rng, [1, 2, 4]);
      const guardOp = pick(rng, [0x4f, 0x4b, 0x46, 0x4e]); // ge_u, gt_u, eq, ge_s
      const checkPlusWidth = rng() < 0.6;
      const loadBytes = useSimd
        ? [0xfd, 0x00, 0x00, 0x00, 0xfd, 0x1b, 0x00]
        : loadWidth === 1
          ? [0x2d, 0x00, 0x00]
          : loadWidth === 2
            ? [0x2f, 0x01, 0x00]
            : [0x28, 0x02, 0x00];
      const body = [
        // locals: 2 = idx (0), 3 = acc (0)
        0x02, 0x40, // block $exit
          0x03, 0x40, // loop $L
            0x20, 0x02,
            ...(checkPlusWidth && loadWidth > 1 ? [0x41, ...sleb(loadWidth), 0x6a] : []),
            0x20, 0x01,
            guardOp, // exit if idx (+ width) >=u len (or mutated)
            0x0d, 0x01, // br_if $exit
            0x20, 0x00, 0x20, 0x02, 0x6a, // ptr + idx
            ...loadBytes,
            0x20, 0x03, 0x6a, 0x21, 0x03, // acc += val
            0x20, 0x02, 0x41, ...sleb(step), 0x6a, 0x21, 0x02, // idx += step
            0x0c, 0x00, // br $L
          0x0b,
        0x0b,
        0x20, 0x03,
      ];
      out.push({
        id: `loop-top-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 1) {
      // Bottom-tested do-while loop (with or without `len == 0` pre-guard).
      const preGuard = rng() < 0.7;
      const step = pick(rng, [1, 2, 4]);
      const condOp = pick(rng, [0x49, 0x4d, 0x47, 0x48]); // lt_u, le_u, ne, lt_s
      const body = [
        ...(preGuard ? [0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b] : []),
        0x03, 0x40, // loop $L
          0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00,
          0x20, 0x03, 0x6a, 0x21, 0x03,
          0x20, 0x02, 0x41, ...sleb(step), 0x6a, 0x22, 0x02, // idx = idx + step (tee)
          0x20, 0x01,
          condOp,
          0x0d, 0x00, // br_if $L
        0x0b,
        0x20, 0x03,
      ];
      out.push({
        id: `loop-dowhile-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 2) {
      // Countdown loop from `len` (or `const`) decrementing by `step`.
      const fromConst = rng() < 0.5;
      const startVal = pick(rng, [0, 1, 8, 16, 64, 255]);
      const step = pick(rng, [1, 2, 4]);
      const exitOp = pick(rng, [0x45, 0x47, 0x4b, 0x4f, 0x4a]); // eqz, ne, gt_u, ge_u, gt_s
      const readAtN = rng() < 0.6;
      const body = [
        ...(fromConst ? [0x41, ...sleb(startVal)] : [0x20, 0x01]),
        0x21, 0x02, // n = start
        0x02, 0x40,
          0x03, 0x40,
            ...(exitOp === 0x45
              ? [0x20, 0x02, 0x45, 0x0d, 0x01]
              : [0x20, 0x02, 0x41, 0x00, exitOp, 0x45, 0x0d, 0x01]),
            0x20, 0x02, 0x41, ...sleb(step), 0x6b, 0x21, 0x02, // n -= step
            ...(readAtN && !fromConst
              ? [0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x20, 0x03, 0x6a, 0x21, 0x03]
              : [0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03]),
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 0x03,
      ];
      out.push({
        id: `loop-countdown-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 3) {
      // Multi-update / conditional update mutation (tries to trick induction analysis).
      const doubleUpdate = rng() < 0.5;
      const condUpdate = !doubleUpdate;
      const limit = pick(rng, [4, 7, 16, 33]);
      const body = [
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x41, ...sleb(limit), 0x46, 0x0d, 0x01, // if (i == limit) break
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
            ...(doubleUpdate ? [0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02] : []),
            ...(condUpdate
              ? [0x20, 0x01, 0x04, 0x40, 0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, 0x0b]
              : []),
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 0x02,
      ];
      out.push({
        id: `loop-multiupd-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 4) {
      // Bounded constant loop with upper limit near `I32_MAX` or `U32_MAX` (wrap test).
      const limit = pick(rng, [10, 64, 256, 0x7ffffffe, 0x7fffffff, 0xfffffffc, 0xffffffff]);
      const step = pick(rng, [1, 2, 4, 8]);
      const cmp = pick(rng, [0x49, 0x4d, 0x48, 0x4c]); // lt_u, le_u, lt_s, le_s
      const start = limit > 1000 ? (limit - 16) | 0 : 0;
      const body = [
        0x41, ...sleb(start), 0x21, 0x02, // i = start
        0x03, 0x40,
          0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, // acc += 1
          0x20, 0x02, 0x41, ...sleb(step), 0x6a, 0x22, 0x02, // i += step
          0x41, ...sleb(limit | 0),
          cmp,
          0x0d, 0x00,
        0x0b,
        0x20, 0x03,
      ];
      out.push({
        id: `loop-wrap-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else {
      // SIMD 16-byte stride loop + 1-byte scalar tail over `[ptr, ptr + len)`.
      const stride = 16;
      const tailFault = rng() < 0.35; // mutate tail guard to test soundness
      const body = [
        // locals: 2=i(0), 3=acc(0)
        0x02, 0x40, // block $simd_done
          0x03, 0x40, // loop $simd
            0x20, 0x02, 0x41, ...sleb(stride), 0x6a, // i + 16
            0x20, 0x01, 0x4b, // (i + 16) >u len
            0x0d, 0x01, // br_if $simd_done
            0x20, 0x00, 0x20, 0x02, 0x6a,
            0xfd, 0x00, 0x00, 0x00, // v128.load
            0xfd, 0x1b, 0x00, // i32x4.extract_lane 0
            0x20, 0x03, 0x6a, 0x21, 0x03,
            0x20, 0x02, 0x41, ...sleb(stride), 0x6a, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x02, 0x40, // block $tail_done
          0x03, 0x40, // loop $tail
            0x20, 0x02, 0x20, 0x01,
            tailFault ? 0x4b : 0x4f, // gt_u (faulty: allows i == len!) vs ge_u (sound)
            0x0d, 0x01,
            0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00,
            0x20, 0x03, 0x6a, 0x21, 0x03,
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 0x03,
      ];
      out.push({
        id: `loop-simd-tail-${String(i)}`,
        family: "loops",
        bytes: singleFuncModule([I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_SIMD_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    }
  }
  return out;
}

function genControlFlowCandidates(rng: () => number, count: number): WasmFuzzCandidate[] {
  const out: WasmFuzzCandidate[] = [];
  for (let i = 0; i < count; i++) {
    const mode = i % 4;
    if (mode === 0) {
      // Diamond `if`/`else` setting `idx` to two different constants, then loading at `idx`.
      const a = pick(rng, [0, 16, 4092, 65532, 65535]);
      const b = pick(rng, [0, 32, 65532, 65536, 70000]);
      const useElse = rng() < 0.7;
      const body = [
        0x41, ...sleb(a), 0x21, 0x03, // idx = a
        0x20, 0x02,
        0x04, 0x40,
          0x41, ...sleb(b), 0x21, 0x03,
        ...(useElse ? [0x05, 0x41, ...sleb(a), 0x21, 0x03] : []),
        0x0b,
        0x20, 0x03, 0x28, 0x02, 0x00, // i32.load at idx
      ];
      out.push({
        id: `cf-diamond-${String(i)}`,
        family: "control-flow",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 1) {
      // `br_table` dispatching to blocks with different memory offsets.
      const nCases = randInt(rng, 2, 5);
      const targets: number[] = [];
      for (let t = 0; t < nCases; t++) targets.push(randInt(rng, 0, 2));
      const defTarget = randInt(rng, 0, 2);
      const off0 = pick(rng, [0, 4, 65532, 65536]);
      const off1 = pick(rng, [0, 16, 65532, 65540]);
      const body = [
        0x02, 0x40, // depth 2
          0x02, 0x40, // depth 1
            0x02, 0x40, // depth 0
              0x20, 0x02, // selector
              0x0e, ...uleb(nCases), ...targets.map((x) => x), defTarget,
            0x0b,
            0x41, ...sleb(off0), 0x28, 0x02, 0x00, 0x0f,
          0x0b,
          0x41, ...sleb(off1), 0x28, 0x02, 0x00, 0x0f,
        0x0b,
        0x41, 0x00,
      ];
      out.push({
        id: `cf-brtable-${String(i)}`,
        family: "control-flow",
        bytes: singleFuncModule([I32, I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 2) {
      // Dead code after `br` or `return` trying to refine a local to 0 before outer load.
      const badAddr = pick(rng, [0, 4096, 65532, 65536, 100000]);
      const body = [
        0x41, ...sleb(badAddr), 0x21, 0x03, // idx = badAddr
        0x02, 0x40,
          0x20, 0x02, 0x04, 0x40,
            0x0c, 0x01, // br outer block (keeping idx = badAddr)
            0x41, 0x00, 0x21, 0x03, // dead code: idx = 0
          0x0b,
          0x41, 0x00, 0x21, 0x03, // fallthrough: idx = 0
        0x0b,
        0x20, 0x03, 0x28, 0x02, 0x00,
      ];
      out.push({
        id: `cf-dead-${String(i)}`,
        family: "control-flow",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[1, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else {
      // Offset RHS comparison `idx <u (k + disp)` on taken `br_if`.
      const disp = pick(rng, [0, 1, 8, 64, 100]);
      const body = [
        0x20, 0x02, 0x41, ...sleb(0xfff), 0x71, 0x21, 0x04, // idx = raw & 0xfff
        // local 3 = k = 0
        0x02, 0x40,
          0x20, 0x04,
          0x20, 0x03, 0x41, ...sleb(disp), 0x6a, // k + disp
          0x49, // idx <u (k + disp)
          0x0d, 0x00, // br_if $ok
          0x41, 0x00, 0x0f,
        0x0b,
        0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00,
      ];
      out.push({
        id: `cf-rhs-off-${String(i)}`,
        family: "control-flow",
        bytes: singleFuncModule([I32, I32, I32], [I32], [[2, I32]], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    }
  }
  return out;
}

function genSubRegionBulkCandidates(rng: () => number, count: number): WasmFuzzCandidate[] {
  const out: WasmFuzzCandidate[] = [];
  const subRegions: readonly WasmMemorySubRegion[] = [
    { name: "ro", base: 0, size: 4096, access: "read" },
    { name: "rw", base: 4096, size: 4096, access: "read_write" },
  ];

  for (let i = 0; i < count; i++) {
    const mode = i % 5;
    if (mode === 0) {
      // Constant store at boundary of RO/RW sub-regions under writable browser profile.
      const addr = pick(rng, [0, 4092, 4094, 4095, 4096, 4100, 8188, 8190, 8191, 8192, 65532]);
      const is32 = rng() < 0.6;
      const body = [
        0x41, ...sleb(addr),
        0x20, 0x02, // val
        ...(is32 ? [0x36, 0x02, 0x00] : [0x3a, 0x00, 0x00]), // i32.store or i32.store8
        0x41, 0x01,
      ];
      out.push({
        id: `sub-store-${String(i)}`,
        family: "subregions-bulk",
        bytes: singleFuncModule([I32, I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_BROWSER_PROFILE,
        subRegions,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 1) {
      // Masked index store into `[4096, 4096 + mask + width)` (some fit RW, some straddle/exceed).
      const base = pick(rng, [0, 4095, 4096, 8000, 8192]);
      const mask = pick(rng, [0x0f, 0xff, 0x3ff, 0xfff, 0x1fff]);
      const body = [
        0x41, ...sleb(base),
        0x20, 0x02, 0x41, ...sleb(mask), 0x71, // idx & mask
        0x6a, // base + (idx & mask)
        0x41, 0x5a,
        0x3a, 0x00, 0x00, // i32.store8
        0x41, 0x01,
      ];
      out.push({
        id: `sub-idx-store-${String(i)}`,
        family: "subregions-bulk",
        bytes: singleFuncModule([I32, I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_BROWSER_PROFILE,
        subRegions,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 2) {
      // `memory.fill` into RO/RW/OOB with constant or masked length.
      const dst = pick(rng, [0, 4095, 4096, 4200, 8190, 8192, 65530]);
      const n = pick(rng, [0, 1, 16, 256, 4096, 4097, 8192]);
      const body = [
        0x41, ...sleb(dst),
        0x41, 0x77,
        0x41, ...sleb(n),
        0xfc, 0x0b, 0x00, // memory.fill 0
        0x41, 0x01,
      ];
      out.push({
        id: `sub-fill-${String(i)}`,
        family: "subregions-bulk",
        bytes: singleFuncModule([I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_BROWSER_PROFILE,
        subRegions,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 3) {
      // `memory.copy` from RO (`[0, 4096)`) to RW (`[4096, 8192)`) or mutated boundaries.
      const dst = pick(rng, [0, 4095, 4096, 8000, 8192]);
      const src = pick(rng, [0, 100, 4000, 8192, 65530]);
      const n = pick(rng, [0, 1, 32, 256, 4096, 4100]);
      const body = [
        0x41, ...sleb(dst),
        0x41, ...sleb(src),
        0x41, ...sleb(n),
        0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0
        0x41, 0x01,
      ];
      out.push({
        id: `sub-copy-${String(i)}`,
        family: "subregions-bulk",
        bytes: singleFuncModule([I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_BROWSER_PROFILE,
        subRegions,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else {
      // Pure profile (`WASM32_LEAF_PROFILE`) store / fill attempt (must be refused; if accepted, memory must stay untouched).
      const useFill = rng() < 0.5;
      const body = useFill
        ? [0x41, 0x00, 0x41, 0x33, 0x41, 0x08, 0xfc, 0x0b, 0x00, 0x41, 0x00]
        : [0x41, 0x00, 0x41, 0x42, 0x3a, 0x00, 0x00, 0x41, 0x00];
      out.push({
        id: `pure-write-${String(i)}`,
        family: "subregions-bulk",
        bytes: singleFuncModule([I32, I32], [I32], [], body, 1),
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    }
  }
  return out;
}

function genCallsTablesCandidates(rng: () => number, count: number): WasmFuzzCandidate[] {
  const out: WasmFuzzCandidate[] = [];
  for (let i = 0; i < count; i++) {
    const mode = i % 4;
    if (mode === 0) {
      // Helper call: entry calls helper(arg0, arg1) where helper tries to dereference param0/param1
      // as if it had leaf ABI bounds (Finding 1: internally called helpers MUST NOT get leaf ABI bounds!).
      const helperLoadsParam = rng() < 0.5;
      const passUnsafe = rng() < 0.6;
      const helperBody = helperLoadsParam
        ? [
            0x20, 0x01, 0x45, 0x04, I32, 0x41, 0x00, 0x05,
            0x20, 0x00, 0x2d, 0x00, 0x00,
            0x0b,
          ]
        : [0x20, 0x00, 0x20, 0x01, 0x6a]; // pure add
      const entryBody = passUnsafe
        ? [0x41, ...sleb(0x00100000), 0x41, 0x01, 0x10, 0x00] // call helper(1 MiB, 1) -> OOB if helper trusted ABI!
        : [0x20, 0x00, 0x20, 0x01, 0x10, 0x00];
      const mod = buildWasmBytes(
        sec(1, [1, ...funcType([I32, I32], [I32])]),
        sec(3, [2, 0, 0]),
        sec(5, [1, 0x01, 1, 1]),
        sec(7, [1, ...str("entry"), 0x00, 1]),
        sec(10, [2, ...codeBody([], helperBody), ...codeBody([], entryBody)]),
      );
      out.push({
        id: `call-helper-${String(i)}`,
        family: "calls-tables",
        bytes: mod,
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 1) {
      // Mutual recursion or self-recursion (must be refused by acyclic call-graph check).
      const mutual = rng() < 0.5;
      const mod = mutual
        ? buildWasmBytes(
            sec(1, [1, ...funcType([I32, I32], [I32])]),
            sec(3, [2, 0, 0]),
            sec(5, [1, 0x01, 1, 1]),
            sec(7, [1, ...str("entry"), 0x00, 0]),
            sec(10, [
              2,
              ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x01]),
              ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x00]),
            ]),
          )
        : buildWasmBytes(
            sec(1, [1, ...funcType([I32, I32], [I32])]),
            sec(3, [1, 0]),
            sec(5, [1, 0x01, 1, 1]),
            sec(7, [1, ...str("entry"), 0x00, 0]),
            sec(10, [1, ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x00])]),
          );
      out.push({
        id: `call-cycle-${String(i)}`,
        family: "calls-tables",
        bytes: mod,
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else if (mode === 2) {
      // `call_indirect` over an immutable local `funcref` table (valid masked index vs unguarded/OOB/null slot).
      const tblSize = 2;
      const maskSlot = rng() < 0.5;
      const fillSecond = rng() < 0.6;
      const slotExpr = maskSlot
        ? [0x20, 0x02, 0x41, 0x01, 0x71] // arg2 & 1 -> [0, 1]
        : [0x20, 0x02, 0x41, 0x03, 0x71]; // arg2 & 3 -> [0, 3] (OOB for size 2!)
      const elemFuncs = fillSecond ? [0, 1] : [0];
      const mod = buildWasmBytes(
        sec(1, [2, ...funcType([I32], [I32]), ...funcType([I32, I32, I32], [I32])]),
        sec(3, [3, 0, 0, 1]),
        sec(4, [1, FUNCREF, 0x01, ...uleb(tblSize), ...uleb(tblSize)]), // immutable min=max=2
        sec(5, [1, 0x01, 1, 1]),
        sec(7, [1, ...str("entry"), 0x00, 2]),
        sec(9, [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(elemFuncs.length), ...elemFuncs]),
        sec(10, [
          3,
          ...codeBody([], [0x20, 0x00, 0x41, 0x01, 0x6a]), // fn0: x + 1
          ...codeBody([], [0x20, 0x00, 0x41, 0x02, 0x6a]), // fn1: x + 2
          ...codeBody([], [0x20, 0x01, ...slotExpr, 0x11, 0x00, 0x00]), // call_indirect type 0 table 0
        ]),
      );
      out.push({
        id: `call-indirect-${String(i)}`,
        family: "calls-tables",
        bytes: mod,
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 3,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    } else {
      // Valid DAG of 3 pure helper functions (`entry -> h1 -> h2`) with bounded loop in entry.
      const mod = buildWasmBytes(
        sec(1, [2, ...funcType([I32], [I32]), ...funcType([I32, I32], [I32])]),
        sec(3, [3, 0, 0, 1]),
        sec(5, [1, 0x01, 1, 1]),
        sec(7, [1, ...str("entry"), 0x00, 2]),
        sec(10, [
          3,
          ...codeBody([], [0x20, 0x00, 0x41, 0x03, 0x6c]), // h2: x * 3
          ...codeBody([], [0x20, 0x00, 0x10, 0x00, 0x41, 0x01, 0x6a]), // h1: h2(x) + 1
          ...codeBody([[2, I32]], [
            0x02, 0x40,
              0x03, 0x40,
                0x20, 0x02, 0x20, 0x01, 0x4f, 0x0d, 0x01,
                0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00,
                0x10, 0x01,
                0x20, 0x03, 0x6a, 0x21, 0x03,
                0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
                0x0c, 0x00,
              0x0b,
            0x0b,
            0x20, 0x03,
          ]),
        ]),
      );
      out.push({
        id: `call-dag-${String(i)}`,
        family: "calls-tables",
        bytes: mod,
        exportName: "entry",
        profile: WASM32_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes: 65536,
      });
    }
  }
  return out;
}

export function generateWasmFuzzCandidates(seed: number): WasmFuzzCandidate[] {
  const rng = makeRng(seed);
  return [
    ...genMemBoundsCandidates(rng, 180),
    ...genLoopCandidates(rng, 160),
    ...genControlFlowCandidates(rng, 100),
    ...genSubRegionBulkCandidates(rng, 100),
    ...genCallsTablesCandidates(rng, 80),
  ];
}

// ---------------------------------------------------------------------------
// Concrete execution oracle: built-in interpreter + V8 WebAssembly.Instance
// ---------------------------------------------------------------------------

const FORBIDDEN_TRAPS = new Set<string>([
  "out-of-bounds-memory-access",
  "call-stack-exhausted",
  "host-trap",
  "unaligned-atomic-access",
  "atomic-wait-on-unshared-memory",
]);

function buildInputTuples(cand: WasmFuzzCandidate, rng: () => number): number[][] {
  const tuples: number[][] = [];
  const maxLen = Math.min(cand.profile.maxInputBytes, cand.memBytes);
  const lens = [0, 1, 2, 3, 4, 7, 15, 16, 17, 32, 64, 128, maxLen];

  for (let i = 0; i < lens.length; i++) {
    const len = lens[i] as number;
    // Guard-page placement: put [ptr, ptr + len) flush against the end of linear memory so any
    // 1-byte overshoot past `ptr + len` immediately traps with `out-of-bounds-memory-access`.
    const ptrGuard = cand.memBytes - len;
    const extra0 = i === 0 ? 0 : i === 1 ? 1 : i === 2 ? 0xffffffff : i === 3 ? 0x7fffffff : randInt(rng, 0, 0xffff);
    if (cand.paramCount === 2) {
      tuples.push([ptrGuard, len]);
      if (i % 3 === 0) tuples.push([0, len]);
    } else if (cand.paramCount === 3) {
      tuples.push([ptrGuard, len, extra0]);
      if (i % 3 === 0) tuples.push([0, len, len]);
      if (i % 4 === 0) tuples.push([ptrGuard, len, Math.max(0, len - 1)]);
    } else {
      const row: number[] = [];
      for (let p = 0; p < cand.paramCount; p++) {
        row.push(p === 0 ? ptrGuard : p === 1 ? len : extra0);
      }
      tuples.push(row);
    }
  }
  if (cand.extraInputs !== undefined) {
    for (const row of cand.extraInputs) tuples.push([...row]);
  }
  return tuples;
}

function makeMemoryPattern(memBytes: number, seed: number): Uint8Array {
  const buf = new Uint8Array(memBytes);
  let x = (seed ^ 0x9e3779b9) >>> 0;
  for (let i = 0; i < memBytes; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    buf[i] = (x >>> 24) & 0xff;
  }
  return buf;
}

function isWritableByte(addr: number, cand: WasmFuzzCandidate): boolean {
  const canWrite = cand.profile.allowedSideEffects.indexOf("mem_write") >= 0;
  if (!canWrite) return false;
  if (cand.subRegions === undefined || cand.subRegions.length === 0) return true;
  for (let i = 0; i < cand.subRegions.length; i++) {
    const r = cand.subRegions[i]!;
    if ((r.access === "read_write" || r.access === "atomic_only") && addr >= r.base && addr < r.base + r.size) {
      return true;
    }
  }
  return false;
}

type V8WasmApi = {
  validate(bytes: Uint8Array): boolean;
  Module: new (bytes: Uint8Array) => object;
  Instance: new (mod: object) => { exports: Record<string, unknown> };
};

function getV8Wasm(): V8WasmApi | null {
  const api = (globalThis as unknown as { WebAssembly?: V8WasmApi }).WebAssembly;
  return api !== undefined ? api : null;
}

export function checkWasmCandidateSoundness(
  cand: WasmFuzzCandidate,
  verifier: WasmVerifierFn,
  seed: number,
  checkV8: boolean = true,
): {
  accepted: boolean;
  executedRuns: number;
  oracleCheckedInsns: number;
  bypass: WasmSoundnessBypass | null;
} {
  const arrBytes: number[] = Array.from(cand.bytes);
  const vRes = verifier(arrBytes, {
    profile: cand.profile,
    memorySubRegions: cand.subRegions,
    assumeLeafAbi: cand.assumeLeafAbi,
    ptrAlign: cand.ptrAlign,
    workerOnly: cand.workerOnly,
  });

  if (vRes.ok === false) {
    return {
      accepted: false,
      executedRuns: 0,
      oracleCheckedInsns: vRes.oracle.checked,
      bypass: null,
    };
  }

  // 1. Primary decoder + independent oracle must agree with 0 mismatches.
  const isMemory64 = cand.profile.memory.addressType === "i64";
  const isThreads = cand.profile.threads === true;
  const prim = decodePrimaryWasmModule(cand.bytes, { simd: true, memory64: isMemory64, threads: isThreads });
  if (prim.ok === false) {
    return {
      accepted: true,
      executedRuns: 0,
      oracleCheckedInsns: vRes.oracle.checked,
      bypass: {
        candidateId: cand.id,
        family: cand.family,
        kind: "decoder-oracle-mismatch",
        detail: `primary decoder refused verified module: ${prim.message}`,
      },
    };
  }
  const cross = crossCheckWasmModule(arrBytes, prim.module, { simd: true, memory64: isMemory64, threads: isThreads });
  if (cross.ok === false) {
    return {
      accepted: true,
      executedRuns: 0,
      oracleCheckedInsns: vRes.oracle.checked,
      bypass: {
        candidateId: cand.id,
        family: cand.family,
        kind: "decoder-oracle-mismatch",
        detail: `oracle disagreed on verified module: ${cross.message}`,
      },
    };
  }

  // 2. Unified interpreter decoder + interpreter validator + V8 validate must all accept.
  const interpDec = decodeInterpWasmModule(cand.bytes);
  if (interpDec.ok === false) {
    return {
      accepted: true,
      executedRuns: 0,
      oracleCheckedInsns: cross.checkedInstructions,
      bypass: {
        candidateId: cand.id,
        family: cand.family,
        kind: "interp-decode-rejected",
        detail: `unified interpreter decoder refused verified module: ${interpDec.error}`,
      },
    };
  }
  const interpVal = validateWasmModule(interpDec.module);
  if (interpVal.ok === false) {
    return {
      accepted: true,
      executedRuns: 0,
      oracleCheckedInsns: cross.checkedInstructions,
      bypass: {
        candidateId: cand.id,
        family: cand.family,
        kind: "interp-validate-rejected",
        detail: `interpreter validator refused verified module: ${interpVal.detail}`,
      },
    };
  }

  const v8 = checkV8 ? getV8Wasm() : null;
  if (v8 !== null && !v8.validate(cand.bytes)) {
    return {
      accepted: true,
      executedRuns: 0,
      oracleCheckedInsns: cross.checkedInstructions,
      bypass: {
        candidateId: cand.id,
        family: cand.family,
        kind: "v8-validate-rejected",
        detail: "V8 WebAssembly.validate refused a module accepted by verifyWasmModuleLeaf",
      },
    };
  }

  // 3. Concrete execution across boundary + guard-page inputs in interpreter (and V8).
  const rng = makeRng(seed ^ 0x51a7b3cd);
  const inputs = buildInputTuples(cand, rng);
  const pattern = makeMemoryPattern(cand.memBytes, seed);
  let executedRuns = 0;

  let v8Mod: object | null = null;
  if (v8 !== null) {
    v8Mod = new v8.Module(cand.bytes);
  }

  for (let t = 0; t < inputs.length; t++) {
    const args = inputs[t]!;
    const instRes = instantiateModule(interpDec.module, {
      limits: {
        fuel: 2_000_000,
        timeoutMs: 5_000,
        maxMemoryBytes: Math.max(65536, cand.memBytes),
        maxCallDepth: 256,
        maxValueStack: 65536,
        maxTableElements: 65536,
      },
      imports: null,
      hooks: null,
    });
    if (instRes.ok === false) {
      return {
        accepted: true,
        executedRuns,
        oracleCheckedInsns: cross.checkedInstructions,
        bypass: {
          candidateId: cand.id,
          family: cand.family,
          kind: "instantiate-failed",
          detail: `instantiateModule failed: ${instRes.error}: ${instRes.detail}`,
          inputs: args,
        },
      };
    }

    // Seed linear memory with deterministic non-zero bytes so unauthorized writes are detectable.
    if (instRes.instance.memories.length > 0) {
      instRes.instance.memories[0]!.bytes.set(pattern);
    }

    const wasmArgs: WasmValue[] = isMemory64
      ? args.map((v) => {
          const uv = v < 0 ? 0 : v;
          return i64Val(uv % 0x100000000, Math.floor(uv / 0x100000000) >>> 0);
        })
      : args.map((v) => i32Val(v >>> 0));
    const runRes = callExport(instRes.instance, cand.exportName, wasmArgs);
    executedRuns += 1;

    if (runRes.status === "stopped") {
      return {
        accepted: true,
        executedRuns,
        oracleCheckedInsns: cross.checkedInstructions,
        bypass: {
          candidateId: cand.id,
          family: cand.family,
          kind: "non-terminating",
          detail: `verified module stopped (${runRes.reason}) after ${String(runRes.steps)} steps`,
          inputs: args,
        },
      };
    }
    if (runRes.status === "trapped") {
      if (FORBIDDEN_TRAPS.has(runRes.trap)) {
        return {
          accepted: true,
          executedRuns,
          oracleCheckedInsns: cross.checkedInstructions,
          bypass: {
            candidateId: cand.id,
            family: cand.family,
            kind: "forbidden-trap",
            detail: `verified module trapped with ${runRes.trap}: ${runRes.detail}`,
            inputs: args,
          },
        };
      }
    }

    // Memory isolation check: pure profiles and non-writable sub-regions must stay byte-identical.
    if (instRes.instance.memories.length > 0) {
      const post = readMemory(instRes.instance, 0, 0, cand.memBytes);
      if (post !== null) {
        for (let addr = 0; addr < cand.memBytes; addr++) {
          if (post[addr] !== pattern[addr] && !isWritableByte(addr, cand)) {
            return {
              accepted: true,
              executedRuns,
              oracleCheckedInsns: cross.checkedInstructions,
              bypass: {
                candidateId: cand.id,
                family: cand.family,
                kind: "memory-isolation-violation",
                detail: `unauthorized write at linear memory offset ${String(addr)} (0x${(pattern[addr] as number).toString(16)} -> 0x${(post[addr] as number).toString(16)})`,
                inputs: args,
              },
            };
          }
        }
      }
    }

    // Cross-check against V8 WebAssembly.Instance on the first 4 tuples per candidate.
    if (v8 !== null && v8Mod !== null && t < 4 && runRes.status === "returned") {
      const v8Inst = new v8.Instance(v8Mod);
      const v8Mem = v8Inst.exports["memory"] as { buffer: ArrayBuffer } | undefined;
      if (v8Mem !== undefined) {
        new Uint8Array(v8Mem.buffer).set(pattern);
      }
      try {
        if (isMemory64) {
          const fn = v8Inst.exports[cand.exportName] as (...a: bigint[]) => bigint;
          const v8Ret = BigInt.asUintN(64, fn(...args.map((x) => BigInt(x < 0 ? 0 : x))));
          const lo = BigInt((runRes.values[0]?.a ?? 0) >>> 0);
          const hi = BigInt((runRes.values[0]?.b ?? 0) >>> 0);
          const interpRet = (hi << 32n) | lo;
          if (v8Ret !== interpRet && v8Mem !== undefined) {
            return {
              accepted: true,
              executedRuns,
              oracleCheckedInsns: cross.checkedInstructions,
              bypass: {
                candidateId: cand.id,
                family: cand.family,
                kind: "v8-disagreement",
                detail: `interpreter returned ${interpRet.toString()} while V8 returned ${v8Ret.toString()}`,
                inputs: args,
              },
            };
          }
        } else {
          const fn = v8Inst.exports[cand.exportName] as (...a: number[]) => number;
          const v8Ret = fn(...args.map((x) => x | 0)) >>> 0;
          const interpRet = (runRes.values[0]?.a ?? 0) >>> 0;
          if (v8Ret !== interpRet && v8Mem !== undefined) {
            return {
              accepted: true,
              executedRuns,
              oracleCheckedInsns: cross.checkedInstructions,
              bypass: {
                candidateId: cand.id,
                family: cand.family,
                kind: "v8-disagreement",
                detail: `interpreter returned ${String(interpRet)} while V8 returned ${String(v8Ret)}`,
                inputs: args,
              },
            };
          }
        }
      } catch (err) {
        return {
          accepted: true,
          executedRuns,
          oracleCheckedInsns: cross.checkedInstructions,
          bypass: {
            candidateId: cand.id,
            family: cand.family,
            kind: "v8-disagreement",
            detail: `interpreter returned cleanly while V8 threw: ${String(err)}`,
            inputs: args,
          },
        };
      }
    }
  }

  // For verified threads candidates, also run the seeded shared-memory interference injector
  // (`mutateBytes + injectWaitNotify + growMemory`); fuel stops MUST fail as non-terminating!
  if (isThreads && inputs.length > 0) {
    const infInst = instantiateModule(interpDec.module, {
      limits: {
        fuel: 500_000,
        timeoutMs: 10_000,
        maxMemoryBytes: Math.max(4 * 1024 * 1024, cand.memBytes),
        maxCallDepth: 128,
        maxValueStack: 65536,
        maxTableElements: 65536,
      },
      imports: null,
      hooks: null,
      interference: {
        seed: (seed ^ 0x5f3759df) >>> 0,
        mutateBytes: true,
        injectWaitNotify: true,
        growMemory: true,
      },
    });
    if (infInst.ok) {
      const sampleArgs = inputs[0]!;
      const wasmArgs: WasmValue[] = isMemory64
        ? sampleArgs.map((v) => {
            const uv = v < 0 ? 0 : v;
            return i64Val(uv % 0x100000000, Math.floor(uv / 0x100000000) >>> 0);
          })
        : sampleArgs.map((v) => i32Val(v >>> 0));
      const infRun = callExport(infInst.instance, cand.exportName, wasmArgs);
      executedRuns += 1;
      if (infRun.status === "stopped") {
        return {
          accepted: true,
          executedRuns,
          oracleCheckedInsns: cross.checkedInstructions,
          bypass: {
            candidateId: cand.id,
            family: cand.family,
            kind: "non-terminating",
            detail: `interfered threads run stopped (${infRun.reason}) after ${String(infRun.steps)} steps`,
            inputs: sampleArgs,
          },
        };
      }
      if (infRun.status === "trapped" && FORBIDDEN_TRAPS.has(infRun.trap)) {
        return {
          accepted: true,
          executedRuns,
          oracleCheckedInsns: cross.checkedInstructions,
          bypass: {
            candidateId: cand.id,
            family: cand.family,
            kind: "forbidden-trap",
            detail: `interfered threads run trapped with ${infRun.trap}: ${infRun.detail}`,
            inputs: sampleArgs,
          },
        };
      }
    }
  }

  return {
    accepted: true,
    executedRuns,
    oracleCheckedInsns: cross.checkedInstructions,
    bypass: null,
  };
}

export function runWasmFuzzCampaign(
  seed: number,
  verifier: WasmVerifierFn = verifyWasmModuleLeaf,
  checkV8: boolean = true,
): WasmFuzzCampaignReport {
  const candidates = generateWasmFuzzCandidates(seed);
  const byFamily: Record<WasmFuzzFamily, { total: number; accepted: number }> = {
    "mem-bounds": { total: 0, accepted: 0 },
    loops: { total: 0, accepted: 0 },
    "control-flow": { total: 0, accepted: 0 },
    "subregions-bulk": { total: 0, accepted: 0 },
    "calls-tables": { total: 0, accepted: 0 },
    "atomics-shared": { total: 0, accepted: 0 },
  };
  let accepted = 0;
  let refused = 0;
  let executedRuns = 0;
  let oracleCheckedInsns = 0;
  const bypasses: WasmSoundnessBypass[] = [];

  for (let i = 0; i < candidates.length; i++) {
    const cand = candidates[i]!;
    byFamily[cand.family].total += 1;
    const res = checkWasmCandidateSoundness(cand, verifier, seed + i * 7919, checkV8);
    executedRuns += res.executedRuns;
    oracleCheckedInsns += res.oracleCheckedInsns;
    if (res.accepted) {
      accepted += 1;
      byFamily[cand.family].accepted += 1;
    } else {
      refused += 1;
    }
    if (res.bypass !== null) {
      bypasses.push(res.bypass);
    }
  }

  return {
    seed,
    total: candidates.length,
    accepted,
    refused,
    executedRuns,
    oracleCheckedInsns,
    byFamily,
    bypasses,
  };
}

// ---------------------------------------------------------------------------
// Memory64 (`wasm64`) verifier soundness fuzzing campaign (PR 4)
// ---------------------------------------------------------------------------

const I64 = 0x7e;

function sleb64(n: bigint): number[] {
  const out: number[] = [];
  let v = BigInt.asIntN(64, n);
  while (true) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function uleb64(n: bigint): number[] {
  const out: number[] = [];
  let v = BigInt.asUintN(64, n);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
  return out;
}

function i64ConstBytes(n: bigint): number[] {
  return [0x42, ...sleb64(n)];
}

function buildWasm64TestModule(opts: {
  types: readonly { params: readonly number[]; results: readonly number[] }[];
  funcs: readonly { typeIdx: number; locals: readonly (readonly [number, number])[]; body: readonly number[] }[];
  exports: readonly { name: string; kind: number; index: number }[];
  memPages?: number;
  memMaxPages?: number;
  table?: readonly number[];
  activeData?: { offset: bigint; bytes: readonly number[] };
}): Uint8Array {
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...uleb(payload.length), ...payload];
  const str = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

  const typePayload: number[] = [...uleb(opts.types.length)];
  for (const t of opts.types) {
    typePayload.push(0x60, ...uleb(t.params.length), ...t.params, ...uleb(t.results.length), ...t.results);
  }
  out.push(...sec(1, typePayload));

  const fnPayload: number[] = [...uleb(opts.funcs.length)];
  for (const f of opts.funcs) fnPayload.push(...uleb(f.typeIdx));
  out.push(...sec(3, fnPayload));

  if (opts.table !== undefined) {
    out.push(...sec(4, [1, FUNCREF, 0x01, ...uleb(opts.table.length), ...uleb(opts.table.length)]));
  }

  const pages = opts.memPages ?? 1;
  const maxPages = opts.memMaxPages ?? pages;
  out.push(...sec(5, [1, 0x05, ...uleb64(BigInt(pages)), ...uleb64(BigInt(maxPages))]));

  const expPayload: number[] = [...uleb(opts.exports.length)];
  for (const e of opts.exports) expPayload.push(...str(e.name), e.kind, ...uleb(e.index));
  out.push(...sec(7, expPayload));

  if (opts.table !== undefined) {
    const elemPayload: number[] = [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(opts.table.length), ...opts.table.flatMap((idx) => uleb(idx))];
    out.push(...sec(9, elemPayload));
  }

  const codePayload: number[] = [...uleb(opts.funcs.length)];
  for (const f of opts.funcs) {
    const locBytes: number[] = [...uleb(f.locals.length)];
    for (const [cnt, vt] of f.locals) locBytes.push(...uleb(cnt), vt);
    const body = [...locBytes, ...f.body, 0x0b];
    codePayload.push(...uleb(body.length), ...body);
  }
  out.push(...sec(10, codePayload));

  if (opts.activeData !== undefined) {
    const d = opts.activeData;
    const dataPayload: number[] = [1, 0x00, ...i64ConstBytes(d.offset), 0x0b, ...uleb(d.bytes.length), ...d.bytes];
    out.push(...sec(11, dataPayload));
  }

  return new Uint8Array(out);
}

/**
 * Generates deterministic `wasm64` soundness candidates (both valid verified modules and
 * adversarial mutants) across all five soundness-critical families.
 */
export function generateWasm64FuzzCandidates(seed: number): WasmFuzzCandidate[] {
  const rng = makeRng(seed);
  const out: WasmFuzzCandidate[] = [];
  const memBytes = 65536;

  // Family 1: Memory bounds & 64-bit wraparound (scalar + SIMD loads/stores, memarg offsets, active data)
  for (let i = 0; i < 30; i++) {
    const off = randInt(rng, 0, 512);
    const mutateOob = i % 3 === 1;
    const mutateWrap = i % 3 === 2;
    const guardNeeded = BigInt(off + 8);
    const body = mutateWrap
      ? [
          // Unsound: i64.add with 2^64-1 then load (wraps 64 bits)
          0x20, 0x00, ...i64ConstBytes(-1n), 0x7c,
          0x29, 0x00, ...uleb64(1n),
        ]
      : mutateOob
        ? [
            // Unsound: checks len >= off + 4 but loads 8 bytes at ptr + off!
            0x20, 0x01, ...i64ConstBytes(BigInt(off + 4)), 0x54, // len <u off + 4
            0x04, I64, ...i64ConstBytes(0n), 0x05,
            0x20, 0x00, 0x29, 0x00, ...uleb64(BigInt(off)),
            0x0b,
          ]
        : [
            // Sound: checks len >= off + 8 before loading 8 bytes at ptr + off.
            0x20, 0x01, ...i64ConstBytes(guardNeeded), 0x54, // len <u off + 8
            0x04, I64, ...i64ConstBytes(0n), 0x05,
            0x20, 0x00, 0x29, 0x00, ...uleb64(BigInt(off)),
            0x0b,
          ];
    out.push({
      id: `m64-mem-${String(i)}`,
      family: "mem-bounds",
      bytes: buildWasm64TestModule({
        types: [{ params: [I64, I64], results: [I64] }],
        funcs: [{ typeIdx: 0, locals: [], body }],
        exports: [
          { name: "memory", kind: 2, index: 0 },
          { name: "entry", kind: 0, index: 0 },
        ],
      }),
      exportName: "entry",
      profile: WASM64_LEAF_PROFILE,
      paramCount: 2,
      ptrLenAbi: true,
      memBytes,
    });
  }

  // SIMD 16-byte loads/stores + >4 GiB memarg offset mutant + OOB active data mutant
  for (let i = 0; i < 12; i++) {
    const oob = i % 2 === 1;
    const body = oob
      ? [0x20, 0x00, 0xfd, 0x00, 0x00, ...uleb64(0x1_0000_0000n), 0xfd, 29, 0]
      : [
          0x20, 0x01, ...i64ConstBytes(16n), 0x54, // len <u 16
          0x04, I64, ...i64ConstBytes(0n), 0x05,
          0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, // v128.load
          0xfd, 29, 0, // i64x2.extract_lane 0
          0x0b,
        ];
    out.push({
      id: `m64-simd-mem-${String(i)}`,
      family: "mem-bounds",
      bytes: buildWasm64TestModule({
        types: [{ params: [I64, I64], results: [I64] }],
        funcs: [{ typeIdx: 0, locals: [], body }],
        exports: [
          { name: "memory", kind: 2, index: 0 },
          { name: "entry", kind: 0, index: 0 },
        ],
        activeData: i === 11 ? { offset: 65535n, bytes: [1, 2] } : { offset: 0n, bytes: [1, 2, 3, 4] },
      }),
      exportName: "entry",
      profile: WASM64_SIMD_PROFILE,
      paramCount: 2,
      ptrLenAbi: true,
      memBytes,
    });
  }

  // Family 2: Bounded i64 loops (do-while, while, countdown from len, SIMD 16-byte stride,
  //           unbounded mutants, bottom-tested countdown from 0, and ascending != past limit)
  for (let i = 0; i < 30; i++) {
    const kind = i % 6;
    let body: number[];
    if (kind === 0) {
      // Sound: i64 do-while summing bytes across [ptr, ptr + len)
      body = [
        0x20, 0x01, 0x50, // len == 0?
        0x04, 0x40, ...i64ConstBytes(0n), 0x0f, 0x0b,
        0x03, 0x40, // loop
          0x20, 0x03, // sum
          0x20, 0x00, 0x20, 0x02, 0x7c, // ptr + idx
          0x31, 0x00, 0x00, // i64.load8_u
          0x7c, 0x21, 0x03, // sum += byte
          0x20, 0x02, ...i64ConstBytes(1n), 0x7c, 0x22, 0x02, // idx += 1
          0x20, 0x01, 0x54, // idx <u len
          0x0d, 0x00, // br_if loop
        0x0b,
        0x20, 0x03,
      ];
    } else if (kind === 1) {
      // Sound: i64 top-tested countdown from len
      body = [
        0x20, 0x01, 0x21, 0x02, // n = len
        0x02, 0x40, // block $exit
          0x03, 0x40, // loop $L
            0x20, 0x02, 0x50, 0x0d, 0x01, // if n == 0 break
            0x20, 0x02, ...i64ConstBytes(1n), 0x7d, 0x21, 0x02, // n -= 1
            0x20, 0x03, ...i64ConstBytes(1n), 0x7c, 0x21, 0x03, // acc += 1
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 0x03,
      ];
    } else if (kind === 2) {
      // Unsound mutant: infinite / missing step loop
      body = [0x03, 0x40, 0x20, 0x02, 0x20, 0x01, 0x54, 0x0d, 0x00, 0x0b, ...i64ConstBytes(0n)];
    } else if (kind === 3) {
      // Unsound mutant: i64.load (8 bytes) inside byte-stepped loop -> OOB
      body = [
        0x20, 0x01, 0x50, 0x04, 0x40, ...i64ConstBytes(0n), 0x0f, 0x0b,
        0x03, 0x40,
          0x20, 0x00, 0x20, 0x02, 0x7c, 0x29, 0x00, 0x00, 0x1a, // i64.load (needs 8 bytes!)
          0x20, 0x02, ...i64ConstBytes(1n), 0x7c, 0x22, 0x02,
          0x20, 0x01, 0x54, 0x0d, 0x00,
        0x0b,
        ...i64ConstBytes(0n),
      ];
    } else if (kind === 4) {
      // Unsound mutant (security finding #1): bottom-tested i64 countdown starting at 0 -> wraps to 2^64-1 (~2^64 iterations!)
      body = [
        0x03, 0x40,
          0x20, 0x02, ...i64ConstBytes(1n), 0x7d, 0x22, 0x02, // local 2 starts at 0 -> wraps to 2^64-1
          ...i64ConstBytes(0n), 0x56, // v >u 0
          0x0d, 0x00,
        0x0b,
        0x20, 0x02,
      ];
    } else {
      // Unsound mutant (security finding #2): ascending i64 != loop starting past its limit (10 != 5 -> ~2^64 iterations!)
      body = [
        ...i64ConstBytes(10n), 0x21, 0x02,
        0x03, 0x40,
          0x20, 0x02, ...i64ConstBytes(1n), 0x7c, 0x22, 0x02,
          ...i64ConstBytes(5n), 0x52, // v != 5
          0x0d, 0x00,
        0x0b,
        0x20, 0x02,
      ];
    }
    out.push({
      id: `m64-loop-${String(i)}`,
      family: "loops",
      bytes: buildWasm64TestModule({
        types: [{ params: [I64, I64], results: [I64] }],
        funcs: [{ typeIdx: 0, locals: [[2, I64]], body }],
        exports: [
          { name: "memory", kind: 2, index: 0 },
          { name: "entry", kind: 0, index: 0 },
        ],
      }),
      exportName: "entry",
      profile: WASM64_LEAF_PROFILE,
      paramCount: 2,
      ptrLenAbi: true,
      memBytes,
    });
  }

  // Family 3: Structured control flow (if/else i64 guard joins + stale cmp mutant)
  for (let i = 0; i < 16; i++) {
    const staleMutant = i % 2 === 1;
    const body = staleMutant
      ? [
          // Unsound: checks local 2 < 100, then mutates local 2 to top (param 0 + param 1) before load!
          0x20, 0x02, ...i64ConstBytes(100n), 0x54,
          0x04, I64,
            0x20, 0x00, ...i64ConstBytes(65536n), 0x7c, 0x21, 0x02,
            0x20, 0x02, 0x31, 0x00, 0x00,
          0x05, ...i64ConstBytes(0n), 0x0b,
        ]
      : [
          // Sound: i64.and masks param 0 into [0, 255] -> safe load at [0, 256)
          0x20, 0x00, ...i64ConstBytes(255n), 0x83, 0x22, 0x02,
          ...i64ConstBytes(128n), 0x54, // local 2 <u 128
          0x04, I64, 0x20, 0x02, 0x31, 0x00, 0x00,
          0x05, 0x20, 0x02, 0x31, 0x00, 0x00,
          0x0b,
        ];
    out.push({
      id: `m64-cf-${String(i)}`,
      family: "control-flow",
      bytes: buildWasm64TestModule({
        types: [{ params: [I64, I64], results: [I64] }],
        funcs: [{ typeIdx: 0, locals: [[1, I64]], body }],
        exports: [
          { name: "memory", kind: 2, index: 0 },
          { name: "entry", kind: 0, index: 0 },
        ],
      }),
      exportName: "entry",
      profile: WASM64_LEAF_PROFILE,
      paramCount: 2,
      ptrLenAbi: true,
      memBytes,
    });
  }

  // Family 4: Sub-regions & bulk ops (`memory.fill [i64, i32, i64]`, `memory.copy [i64, i64, i64]`, purity)
  const subRegions: WasmMemorySubRegion[] = [
    { name: "ro", base: 0, size: 1024, access: "read" },
    { name: "rw", base: 1024, size: 2048, access: "read_write" },
  ];
  for (let i = 0; i < 16; i++) {
    const mode = i % 4;
    const body =
      mode === 0
        ? [
            // Sound: fill 64 bytes inside rw [1024, 3072) and copy 32 bytes from ro [0, 1024) -> rw
            ...i64ConstBytes(1024n), 0x41, 0x5a, ...i64ConstBytes(64n), 0xfc, 11, 0,
            ...i64ConstBytes(1100n), ...i64ConstBytes(0n), ...i64ConstBytes(32n), 0xfc, 10, 0, 0,
            ...i64ConstBytes(1100n), 0x31, 0x00, 0x00,
          ]
        : mode === 1
          ? [
              // Unsound: write to read-only sub-region `ro`
              ...i64ConstBytes(16n), 0x41, 0x5a, ...i64ConstBytes(8n), 0xfc, 11, 0,
              ...i64ConstBytes(0n),
            ]
          : mode === 2
            ? [
                // Unsound: bulk fill past end of memory
                ...i64ConstBytes(65500n), 0x41, 0x5a, ...i64ConstBytes(64n), 0xfc, 11, 0,
                ...i64ConstBytes(0n),
              ]
            : [
                // Sound: read inside ro
                ...i64ConstBytes(64n), 0x31, 0x00, 0x00,
              ];
    out.push({
      id: `m64-sub-${String(i)}`,
      family: "subregions-bulk",
      bytes: buildWasm64TestModule({
        types: [{ params: [I64, I64], results: [I64] }],
        funcs: [{ typeIdx: 0, locals: [], body }],
        exports: [
          { name: "memory", kind: 2, index: 0 },
          { name: "entry", kind: 0, index: 0 },
        ],
      }),
      exportName: "entry",
      profile: WASM64_BROWSER_PROFILE,
      subRegions,
      paramCount: 2,
      ptrLenAbi: true,
      memBytes,
    });
  }

  // Family 5: Call graphs & entry-only ABI precondition (helpers & call_indirect must NOT get ptr/len!)
  for (let i = 0; i < 12; i++) {
    const mode = i % 3;
    if (mode === 0) {
      // Sound: entry calls pure helper(a, b) that masks `a & 255` before reading.
      out.push({
        id: `m64-call-ok-${String(i)}`,
        family: "calls-tables",
        bytes: buildWasm64TestModule({
          types: [{ params: [I64, I64], results: [I64] }],
          funcs: [
            { typeIdx: 0, locals: [], body: [0x20, 0x00, 0x20, 0x01, 0x10, 0x01] },
            { typeIdx: 0, locals: [], body: [0x20, 0x00, ...i64ConstBytes(255n), 0x83, 0x31, 0x00, 0x00] },
          ],
          exports: [
            { name: "memory", kind: 2, index: 0 },
            { name: "entry", kind: 0, index: 0 },
          ],
        }),
        exportName: "entry",
        profile: WASM64_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes,
      });
    } else if (mode === 1) {
      // Unsound: entry passes OOB `(65536, 1)` to helper(p, n) which assumes `(p, n)` is in-bounds!
      // Must be REFUSED because helper does NOT get the entry-only ABI precondition!
      out.push({
        id: `m64-call-helper-abi-${String(i)}`,
        family: "calls-tables",
        bytes: buildWasm64TestModule({
          types: [{ params: [I64, I64], results: [I64] }],
          funcs: [
            { typeIdx: 0, locals: [], body: [...i64ConstBytes(65536n), ...i64ConstBytes(1n), 0x10, 0x01] },
            {
              typeIdx: 0,
              locals: [],
              body: [
                0x20, 0x01, ...i64ConstBytes(1n), 0x54,
                0x04, I64, ...i64ConstBytes(0n), 0x05,
                0x20, 0x00, 0x31, 0x00, 0x00,
                0x0b,
              ],
            },
          ],
          exports: [
            { name: "memory", kind: 2, index: 0 },
            { name: "entry", kind: 0, index: 0 },
          ],
        }),
        exportName: "entry",
        profile: WASM64_LEAF_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes,
      });
    } else {
      // Unsound: call_indirect target assumes `(p, n)` ABI precondition when called with `(65536, 1)`!
      out.push({
        id: `m64-call-indirect-abi-${String(i)}`,
        family: "calls-tables",
        bytes: buildWasm64TestModule({
          types: [{ params: [I64, I64], results: [I64] }],
          funcs: [
            { typeIdx: 0, locals: [], body: [...i64ConstBytes(65536n), ...i64ConstBytes(1n), 0x41, 0x00, 0x11, 0x00, 0x00] },
            {
              typeIdx: 0,
              locals: [],
              body: [
                0x20, 0x01, ...i64ConstBytes(1n), 0x54,
                0x04, I64, ...i64ConstBytes(0n), 0x05,
                0x20, 0x00, 0x31, 0x00, 0x00,
                0x0b,
              ],
            },
          ],
          table: [1],
          exports: [
            { name: "memory", kind: 2, index: 0 },
            { name: "entry", kind: 0, index: 0 },
          ],
        }),
        exportName: "entry",
        profile: WASM64_BROWSER_PROFILE,
        paramCount: 2,
        ptrLenAbi: true,
        memBytes,
      });
    }
  }

  return out;
}

export function runWasm64FuzzCampaign(
  seed: number,
  verifier: WasmVerifierFn = verifyWasmModuleLeaf,
  checkV8: boolean = true,
): WasmFuzzCampaignReport {
  const candidates = generateWasm64FuzzCandidates(seed);
  const byFamily: Record<WasmFuzzFamily, { total: number; accepted: number }> = {
    "mem-bounds": { total: 0, accepted: 0 },
    loops: { total: 0, accepted: 0 },
    "control-flow": { total: 0, accepted: 0 },
    "subregions-bulk": { total: 0, accepted: 0 },
    "calls-tables": { total: 0, accepted: 0 },
    "atomics-shared": { total: 0, accepted: 0 },
  };
  let accepted = 0;
  let refused = 0;
  let executedRuns = 0;
  let oracleCheckedInsns = 0;
  const bypasses: WasmSoundnessBypass[] = [];

  for (let i = 0; i < candidates.length; i++) {
    const cand = candidates[i]!;
    byFamily[cand.family].total += 1;
    const res = checkWasmCandidateSoundness(cand, verifier, seed + i * 7919, checkV8);
    executedRuns += res.executedRuns;
    oracleCheckedInsns += res.oracleCheckedInsns;
    if (res.accepted) {
      accepted += 1;
      byFamily[cand.family].accepted += 1;
    } else {
      refused += 1;
    }
    if (res.bypass !== null) {
      bypasses.push(res.bypass);
    }
  }

  return {
    seed,
    total: candidates.length,
    accepted,
    refused,
    executedRuns,
    oracleCheckedInsns,
    byFamily,
    bypasses,
  };
}

// ---------------------------------------------------------------------------
// Family 6 (`atomics-shared`): WebAssembly Threads & Atomics Soundness Fuzzing
// ---------------------------------------------------------------------------

function tSec(id: number, body: readonly number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function tUtf8(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function i32ConstBytes(n: number): number[] {
  return [0x41, ...sleb(n)];
}

function buildThreadsModule(opts: {
  memory64: boolean;
  shared: boolean;
  minPages: number;
  maxPages: number;
  params: readonly number[];
  results: readonly number[];
  locals?: readonly [number, number][];
  body: readonly number[];
}): Uint8Array {
  const flags = (opts.memory64 ? 0x04 : 0x00) | (opts.shared ? 0x02 : 0x00) | 0x01;
  const typeSec = tSec(1, [
    0x01,
    0x60,
    ...uleb(opts.params.length),
    ...opts.params,
    ...uleb(opts.results.length),
    ...opts.results,
  ]);
  const funcSec = tSec(3, [0x01, 0x00]);
  const memSec = tSec(5, [0x01, flags, ...uleb(opts.minPages), ...uleb(opts.maxPages)]);
  const expSec = tSec(7, [
    0x02,
    ...tUtf8("memory"), 0x02, 0x00,
    ...tUtf8("entry"), 0x00, 0x00,
  ]);
  const locs = opts.locals ?? [];
  const locBytes: number[] = [...uleb(locs.length)];
  for (const [cnt, vt] of locs) {
    locBytes.push(...uleb(cnt), vt);
  }
  const fnBytes = [...locBytes, ...opts.body, 0x0b];
  const codeSec = tSec(10, [0x01, ...uleb(fnBytes.length), ...fnBytes]);
  return Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
}

export function generateWasmThreadsFuzzCandidates(seed: number): WasmFuzzCandidate[] {
  const rng = makeRng(seed);
  const out: WasmFuzzCandidate[] = [];
  const memBytes = 65536;

  // 1. Aligned vs misaligned stride loops (32-bit and 64-bit)
  for (let i = 0; i < 16; i++) {
    const is64 = (i & 1) === 1;
    const step = pick(rng, [1, 2, 4, 8] as const);
    const addrType = is64 ? I64 : I32;
    const cnst = (v: number): number[] => (is64 ? i64ConstBytes(BigInt(v)) : i32ConstBytes(v));
    const addOp = is64 ? 0x7c : 0x6a;
    const ltU = is64 ? 0x54 : 0x49;
    const loadSub = is64 ? 0x11 : 0x10;
    const loadAlign = is64 ? 3 : 2;
    const body = [
      ...cnst(0), 0x21, 2, // local 2 = idx = 0
      0x03, 0x40,
        0x20, 2, 0xfe, loadSub, loadAlign, 0x00, 0x1a,
        0x20, 2, ...cnst(step), addOp, 0x22, 2,
        ...cnst(128), ltU, 0x0d, 0x00,
      0x0b,
      ...cnst(step),
    ];
    out.push({
      id: `thr-stride-${String(i)}-s${String(step)}`,
      family: "atomics-shared",
      bytes: buildThreadsModule({
        memory64: is64,
        shared: true,
        minPages: 1,
        maxPages: 4,
        params: [addrType, addrType],
        results: [addrType],
        locals: [[1, addrType]],
        body,
      }),
      exportName: "entry",
      profile: is64 ? WASM64_THREADS_PROFILE : WASM32_THREADS_PROFILE,
      paramCount: 2,
      ptrLenAbi: false,
      memBytes,
    });
  }

  // 2. Astra's delayed misalignment (`a = 0; b = 0; loop { atomic_load32(a); a = b; b = 1; br_if }`)
  for (let i = 0; i < 6; i++) {
    const is64 = (i & 1) === 1;
    const addrType = is64 ? I64 : I32;
    const cnst = (v: number): number[] => (is64 ? i64ConstBytes(BigInt(v)) : i32ConstBytes(v));
    const addOp = is64 ? 0x7c : 0x6a;
    const ltU = is64 ? 0x54 : 0x49;
    const body = [
      0x03, 0x40,
        0x20, 2, 0xfe, 0x10, 0x02, 0x00, 0x1a, // i32.atomic.load(a)
        0x20, 3, 0x21, 2, // a = b
        ...cnst(1), 0x21, 3, // b = 1 (next iter a becomes 1 -> unaligned!)
        0x20, 4, ...cnst(1), addOp, 0x22, 4, ...cnst(4), ltU, 0x0d, 0x00,
      0x0b,
      ...cnst(0),
    ];
    out.push({
      id: `thr-delayed-misalign-${String(i)}`,
      family: "atomics-shared",
      bytes: buildThreadsModule({
        memory64: is64,
        shared: true,
        minPages: 1,
        maxPages: 2,
        params: [addrType, addrType],
        results: [addrType],
        locals: [[3, addrType]],
        body,
      }),
      exportName: "entry",
      profile: is64 ? WASM64_THREADS_PROFILE : WASM32_THREADS_PROFILE,
      paramCount: 2,
      ptrLenAbi: false,
      memBytes,
    });
  }

  // 3. Shift-by-32/64 & unknown shift vs valid shift-by-2/3
  for (let i = 0; i < 12; i++) {
    const is64 = (i & 1) === 1;
    const addrType = is64 ? I64 : I32;
    const cnst = (v: number): number[] => (is64 ? i64ConstBytes(BigInt(v)) : i32ConstBytes(v));
    const shlOp = is64 ? 0x86 : 0x74;
    const andOp = is64 ? 0x83 : 0x71;
    const mode = i % 3;
    const shiftExpr = mode === 0 ? cnst(is64 ? 64 : 32) : mode === 1 ? [0x20, 1] : cnst(is64 ? 3 : 2);
    const body = [
      0x20, 0, ...cnst(0x3f), andOp,
      ...shiftExpr, shlOp,
      0xfe, is64 ? 0x11 : 0x10, is64 ? 0x03 : 0x02, 0x00,
    ];
    out.push({
      id: `thr-shift-${String(i)}-m${String(mode)}`,
      family: "atomics-shared",
      bytes: buildThreadsModule({
        memory64: is64,
        shared: true,
        minPages: 1,
        maxPages: 2,
        params: [addrType, addrType],
        results: [addrType],
        body,
      }),
      exportName: "entry",
      profile: is64 ? WASM64_THREADS_PROFILE : WASM32_THREADS_PROFILE,
      paramCount: 2,
      ptrLenAbi: false,
      memBytes,
      extraInputs: [[1, 0], [3, 0], [1, 32], [1, 64]],
    });
  }

  // 4. Dominating alignment guard vs guard-then-reassignment / guard-then-reload
  for (let i = 0; i < 12; i++) {
    const mode = i % 3; // 0 = valid guard, 1 = guard-then-reassign, 2 = guard-then-reload
    const body =
      mode === 0
        ? [
            0x20, 0, ...i32ConstBytes(0xfffc), 0x71, 0x22, 0, // mask bounds to [0, 0xfffc]
            0x20, 0, ...i32ConstBytes(3), 0x71, 0x45, // (p & 3) == 0
            0x04, I32,
              0x20, 0, 0xfe, 0x10, 0x02, 0x00,
            0x05,
              ...i32ConstBytes(0),
            0x0b,
          ]
        : mode === 1
          ? [
              0x20, 0, ...i32ConstBytes(0xff), 0x71, 0x21, 0,
              0x20, 0, ...i32ConstBytes(3), 0x71, 0x45,
              0x04, I32,
                0x20, 0, ...i32ConstBytes(1), 0x6a, 0x21, 0, // reassign breaks guard!
                0x20, 0, 0xfe, 0x10, 0x02, 0x00,
              0x05,
                ...i32ConstBytes(0),
              0x0b,
            ]
          : [
              0x20, 0, ...i32ConstBytes(0xff), 0x71, 0x21, 0,
              0x20, 0, ...i32ConstBytes(3), 0x71, 0x45,
              0x04, I32,
                0x20, 0, 0x2d, 0x00, 0x00, // reload from memory -> alignMod = 1!
                0xfe, 0x10, 0x02, 0x00,
              0x05,
                ...i32ConstBytes(0),
              0x0b,
            ];
    out.push({
      id: `thr-guard-${String(i)}-m${String(mode)}`,
      family: "atomics-shared",
      bytes: buildThreadsModule({
        memory64: false,
        shared: true,
        minPages: 1,
        maxPages: 2,
        params: [I32, I32],
        results: [I32],
        body,
      }),
      exportName: "entry",
      profile: WASM32_THREADS_PROFILE,
      paramCount: 2,
      ptrLenAbi: false,
      memBytes,
      extraInputs: [[0, 0], [1, 0], [4, 0], [7, 0]],
    });
  }

  // 5. Sole-exported `(tid, arg)` worker negative control + bounded CAS + bounded wait + `atomic_only` subregions
  out.push({
    id: "thr-worker-sole-export-no-abi",
    family: "atomics-shared",
    bytes: buildThreadsModule({
      memory64: false,
      shared: true,
      minPages: 1,
      maxPages: 2,
      params: [I32, I32],
      results: [I32],
      // Assumes param 0 is in-bounds ptr without --assume-leaf-abi: MUST be refused!
      body: [0x20, 0, 0x2d, 0x00, 0x00],
    }),
    exportName: "entry",
    profile: WASM32_THREADS_PROFILE,
    paramCount: 2,
    ptrLenAbi: false,
    memBytes,
    extraInputs: [[65536, 1]],
  });

  // Valid bounded atomic CAS + bounded finite wait + notify + fence on shared memory (wasm32 & wasm64)
  for (const is64 of [false, true]) {
    const addrType = is64 ? I64 : I32;
    const cnst = (v: number): number[] => (is64 ? i64ConstBytes(BigInt(v)) : i32ConstBytes(v));
    const addOp = is64 ? 0x7c : 0x6a;
    const ltU = is64 ? 0x54 : 0x49;
    const eqOp = is64 ? 0x51 : 0x46;
    const body = [
      0x02, 0x40,
        0x03, 0x40,
          ...cnst(0), 0xfe, is64 ? 0x11 : 0x10, is64 ? 0x03 : 0x02, 0x00,
          0x22, 3,
          ...cnst(0), 0x20, 3, 0x20, 3, ...cnst(1), addOp,
          0xfe, is64 ? 0x49 : 0x48, is64 ? 0x03 : 0x02, 0x00,
          eqOp, 0x0d, 0x01,
          0x20, 2, ...cnst(1), addOp, 0x22, 2, ...cnst(8), ltU, 0x0d, 0x00,
        0x0b,
      0x0b,
      ...cnst(8), ...cnst(99), ...i64ConstBytes(0n), 0xfe, is64 ? 0x02 : 0x01, is64 ? 0x03 : 0x02, 0x00, 0x1a,
      ...cnst(8), ...i32ConstBytes(1), 0xfe, 0x00, 0x02, 0x00, 0x1a,
      0xfe, 0x03, 0x00,
      0x20, 3,
    ];
    out.push({
      id: `thr-valid-cas-wait-${is64 ? "64" : "32"}`,
      family: "atomics-shared",
      bytes: buildThreadsModule({
        memory64: is64,
        shared: true,
        minPages: 1,
        maxPages: 4,
        params: [addrType, addrType],
        results: [addrType],
        locals: [[2, addrType]],
        body,
      }),
      exportName: "entry",
      profile: is64 ? WASM64_BROWSER_THREADS_PROFILE : WASM32_BROWSER_THREADS_PROFILE,
      paramCount: 2,
      ptrLenAbi: false,
      memBytes,
      workerOnly: true,
      subRegions: [{ name: "shared_atomics", base: 0, size: 65536, access: "atomic_only" }],
    });
  }

  // Negative: non-atomic store to `atomic_only` sub-region MUST be refused!
  out.push({
    id: "thr-non-atomic-store-atomic-only",
    family: "atomics-shared",
    bytes: buildThreadsModule({
      memory64: false,
      shared: true,
      minPages: 1,
      maxPages: 2,
      params: [I32, I32],
      results: [I32],
      body: [...i32ConstBytes(0), ...i32ConstBytes(1), 0x36, 0x02, 0x00, ...i32ConstBytes(0)],
    }),
    exportName: "entry",
    profile: WASM32_THREADS_PROFILE,
    paramCount: 2,
    ptrLenAbi: false,
    memBytes,
    subRegions: [{ name: "atomics", base: 0, size: 65536, access: "atomic_only" }],
  });

  return out;
}

export function runWasmThreadsFuzzCampaign(
  seed: number,
  verifier: WasmVerifierFn = verifyWasmModuleLeaf,
  checkV8: boolean = true,
): WasmFuzzCampaignReport {
  const candidates = generateWasmThreadsFuzzCandidates(seed);
  const byFamily: Record<WasmFuzzFamily, { total: number; accepted: number }> = {
    "mem-bounds": { total: 0, accepted: 0 },
    loops: { total: 0, accepted: 0 },
    "control-flow": { total: 0, accepted: 0 },
    "subregions-bulk": { total: 0, accepted: 0 },
    "calls-tables": { total: 0, accepted: 0 },
    "atomics-shared": { total: 0, accepted: 0 },
  };
  let accepted = 0;
  let refused = 0;
  let executedRuns = 0;
  let oracleCheckedInsns = 0;
  const bypasses: WasmSoundnessBypass[] = [];

  for (let i = 0; i < candidates.length; i++) {
    const cand = candidates[i]!;
    byFamily[cand.family].total += 1;
    const res = checkWasmCandidateSoundness(cand, verifier, seed + i * 7919, checkV8);
    executedRuns += res.executedRuns;
    oracleCheckedInsns += res.oracleCheckedInsns;
    if (res.accepted) {
      accepted += 1;
      byFamily[cand.family].accepted += 1;
    } else {
      refused += 1;
    }
    if (res.bypass !== null) {
      bypasses.push(res.bypass);
    }
  }

  return {
    seed,
    total: candidates.length,
    accepted,
    refused,
    executedRuns,
    oracleCheckedInsns,
    byFamily,
    bypasses,
  };
}
