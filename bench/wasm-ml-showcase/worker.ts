/**
 * Persistent worker_threads worker for bench/wasm-ml-showcase.
 *
 * Each worker instantiates the shared-memory WebAssembly modules once against the
 * host-provided SharedArrayBuffer-backed WebAssembly.Memory (4 MiB, min=max=64 pages)
 * and synchronizes over an Int32Array control block via Atomics.wait / Atomics.notify.
 */
import { parentPort, workerData } from "node:worker_threads";

type KernelExports = {
  gemv_q4_k_q8_k_range: (qs: number, q8: number, sc: number, out: number, r0: number, r1: number, nsb: number) => number;
  gemv_q4_0_q8_0_range: (w: number, x: number, out: number, r0: number, r1: number, nb: number) => number;
  conv2d_3x3_tile_f32: (
    src: number, w: number, bias: number, dst: number,
    cin: number, h: number, width: number, cout: number, y0: number, y1: number,
  ) => number;
};

type WasmInstanceLike = { exports: Record<string, unknown> };
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown, imports: Record<string, Record<string, unknown>>) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

// Control block layout (Int32Array over SharedArrayBuffer):
//   [0]: epoch (incremented by main to start a job; -1 = shutdown)
//   [1]: doneCount (workers increment; last worker calls Atomics.notify)
//   [2]: totalWorkers
//   [3]: engineId (0 = zerolang, 1 = a-fixed, 2 = a-best)
//   [4]: opId (0 = gemv_q4_k, 1 = gemv_q4_0, 2 = conv2d_3x3)
//   [5..14]: common kernel args
//   [16 + tid*2]: rangeStart for worker tid
//   [16 + tid*2 + 1]: rangeEnd for worker tid
//   [48 + tid]: status code returned by worker tid
export const CTRL_EPOCH = 0;
export const CTRL_DONE = 1;
export const CTRL_WORKERS = 2;
export const CTRL_ENGINE = 3;
export const CTRL_OP = 4;
export const CTRL_ARG0 = 5;
export const CTRL_RANGES_BASE = 16;
export const CTRL_STATUS_BASE = 48;

type WorkerInitData = {
  tid: number;
  memory: unknown;
  ctrlBuf: SharedArrayBuffer;
  zeroSharedBytes: Uint8Array;
  aFixedSharedBytes: Uint8Array | null;
  aBestSharedBytes: Uint8Array | null;
};

function instantiate(bytes: Uint8Array, memory: unknown): KernelExports {
  const inst = new WASM_API.Instance(new WASM_API.Module(bytes), { env: { memory } });
  return inst.exports as unknown as KernelExports;
}

if (parentPort !== null && workerData !== undefined) {
  const data = workerData as WorkerInitData;
  const ctrl = new Int32Array(data.ctrlBuf);
  const engines: (KernelExports | null)[] = [
    instantiate(data.zeroSharedBytes, data.memory),
    data.aFixedSharedBytes !== null ? instantiate(data.aFixedSharedBytes, data.memory) : null,
    data.aBestSharedBytes !== null ? instantiate(data.aBestSharedBytes, data.memory) : null,
  ];
  parentPort.postMessage({ ready: true, tid: data.tid });

  let lastEpoch = 0;
  for (;;) {
    Atomics.wait(ctrl, CTRL_EPOCH, lastEpoch);
    const epoch = Atomics.load(ctrl, CTRL_EPOCH);
    if (epoch < 0) break;
    if (epoch === lastEpoch) continue;
    lastEpoch = epoch;

    const eng = engines[Atomics.load(ctrl, CTRL_ENGINE)];
    const op = Atomics.load(ctrl, CTRL_OP);
    const r0 = Atomics.load(ctrl, CTRL_RANGES_BASE + data.tid * 2);
    const r1 = Atomics.load(ctrl, CTRL_RANGES_BASE + data.tid * 2 + 1);
    let rc = 1;
    if (eng !== null && eng !== undefined) {
      if (op === 0) {
        rc = eng.gemv_q4_k_q8_k_range(
          Atomics.load(ctrl, CTRL_ARG0),
          Atomics.load(ctrl, CTRL_ARG0 + 1),
          Atomics.load(ctrl, CTRL_ARG0 + 2),
          Atomics.load(ctrl, CTRL_ARG0 + 3),
          r0,
          r1,
          Atomics.load(ctrl, CTRL_ARG0 + 4),
        );
      } else if (op === 1) {
        rc = eng.gemv_q4_0_q8_0_range(
          Atomics.load(ctrl, CTRL_ARG0),
          Atomics.load(ctrl, CTRL_ARG0 + 1),
          Atomics.load(ctrl, CTRL_ARG0 + 2),
          r0,
          r1,
          Atomics.load(ctrl, CTRL_ARG0 + 3),
        );
      } else if (op === 2) {
        rc = eng.conv2d_3x3_tile_f32(
          Atomics.load(ctrl, CTRL_ARG0),
          Atomics.load(ctrl, CTRL_ARG0 + 1),
          Atomics.load(ctrl, CTRL_ARG0 + 2),
          Atomics.load(ctrl, CTRL_ARG0 + 3),
          Atomics.load(ctrl, CTRL_ARG0 + 4),
          Atomics.load(ctrl, CTRL_ARG0 + 5),
          Atomics.load(ctrl, CTRL_ARG0 + 6),
          Atomics.load(ctrl, CTRL_ARG0 + 7),
          r0,
          r1,
        );
      }
    }
    Atomics.store(ctrl, CTRL_STATUS_BASE + data.tid, rc);
    const finished = Atomics.add(ctrl, CTRL_DONE, 1) + 1;
    if (finished === Atomics.load(ctrl, CTRL_WORKERS)) {
      Atomics.notify(ctrl, CTRL_DONE);
    }
  }
}
