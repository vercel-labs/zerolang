// Persistent Web Worker for examples/ocean-wasm/ocean-threads.wasm.
// Receives the compiled WebAssembly.Module, shared 256-page WebAssembly.Memory,
// and a small SharedArrayBuffer control block, then runs step_frame_worker in a
// blocking Atomics.wait loop (valid on workers where [[CanBlock]] = true).
self.onmessage = ({ data }) => {
  const { module, memory, ctrlSab, tid } = data;
  const instance = new WebAssembly.Instance(module, { env: { memory } });
  const { step_frame_worker } = instance.exports;
  const ctrl = new Int32Array(ctrlSab);
  // ctrl layout: [0]=gen, [1]=activeW, [2]=w, [3]=h, [4]=timeMs, [5]=flags, [6]=doneCount, [7]=shutdown
  Atomics.add(ctrl, 6, 1);
  Atomics.notify(ctrl, 6, 1);
  let lastGen = 0;
  while (true) {
    Atomics.wait(ctrl, 0, lastGen);
    const gen = Atomics.load(ctrl, 0);
    if (Atomics.load(ctrl, 7) !== 0) break;
    lastGen = gen;
    const activeW = Atomics.load(ctrl, 1);
    if (tid < activeW) {
      step_frame_worker(
        tid,
        activeW,
        Atomics.load(ctrl, 2),
        Atomics.load(ctrl, 3),
        Atomics.load(ctrl, 4),
        Atomics.load(ctrl, 5),
      );
      if (Atomics.add(ctrl, 6, 1) + 1 === activeW) {
        Atomics.notify(ctrl, 6, 1);
      }
    }
  }
};
