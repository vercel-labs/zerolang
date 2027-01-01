// One simulation worker for fireworks-threads.wasm. ctrl: [0] go, [1] workers, [2] pack, [3] stop, [4] done
self.onmessage = ({ data: { module, memory, ctrl, tid } }) => {
  const { work } = new WebAssembly.Instance(module, { env: { memory } }).exports;
  let last = 0;
  Atomics.add(ctrl, 4, 1);
  Atomics.notify(ctrl, 4);
  while (true) {
    Atomics.wait(ctrl, 0, last);
    last = Atomics.load(ctrl, 0);
    if (Atomics.load(ctrl, 3)) return;
    work(tid, ctrl[1], ctrl[2]);
    if (Atomics.add(ctrl, 4, 1) + 1 === ctrl[1]) Atomics.notify(ctrl, 4);
  }
};
