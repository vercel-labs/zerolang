/**
 * Tests for examples/fireworks/: both wasm32 modules (format, lint, pack, validation, verification,
 * committed bytes, a run of the whole show, the soundtrack, single-thread and threaded agreement),
 * the AArch64 program (format, lint, pack, whole-image verification, and a frame and the soundtrack
 * on AArch64 Linux) and the page files.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ROOT, runCli } from "../../../test/harness.ts";

const DIR = dirname(dirname(fileURLToPath(import.meta.url)));
const sha = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");

function ok(args: string[]): Record<string, unknown> {
  const res = runCli(args);
  assert.equal(res.status, 0, `${args.join(" ")}\n${res.stdout}${res.stderr}`);
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

const MODULES = [
  { name: "fireworks", target: "wasm32-browser", functions: 48, flags: [] },
  { name: "fireworks-threads", target: "wasm32-browser-threads", functions: 35, flags: ["--worker-only"] },
];

for (const m of MODULES) {
  test(`${m.name}.wasm matches its source and every function verifies`, () => {
    const hex = join(DIR, "src", "wasm32", `${m.name}.hex`);
    const dir = mkdtempSync(join(tmpdir(), "zero-fireworks-"));
    try {
      ok(["fmt", "--target", m.target, "--file", hex, "--check"]);
      ok(["lint-offsets", "--target", m.target, "--file", hex]);
      ok(["lint", "--target", m.target, "--file", hex]);
      const packed = join(dir, "packed.wasm");
      ok(["pack", "--file", hex, "--out", packed]);
      const committed = readFileSync(join(DIR, `${m.name}.wasm`));
      assert.deepEqual(readFileSync(packed), committed, `committed ${m.name}.wasm matches zero pack`);
      ok(["validate-wasm", "--wasm", packed, "--target", m.target, "--require-padded", "--json"]);
      const ver = ok(["verify-wasm-leaf", "--wasm", packed, "--target", m.target, ...m.flags, "--json"]);
      assert.equal(ver.code, "verified");
      assert.ok(String(ver.message).includes(`verified ${String(m.functions)} wasm32 function(s)`));

      // A changed instruction byte must not verify.
      const broken = Buffer.from(committed);
      broken[broken.indexOf(Buffer.from([0x03, 0x40])) + 1] = 0x05;
      const bad = join(dir, "bad.wasm");
      writeFileSync(bad, broken);
      assert.notEqual(runCli(["verify-wasm-leaf", "--wasm", bad, "--target", m.target, ...m.flags, "--json"]).status, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

type Show = {
  memory: WebAssembly.Memory;
  audio: () => number;
  start: () => void;
  clear: () => void;
  step: () => void;
  draw: () => void;
  tables: () => number;
};

function openShow(): Show {
  const bytes = readFileSync(join(DIR, "fireworks.wasm"));
  return new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports as unknown as Show;
}

test("the soundtrack is a fixed 18-second stereo WAV", () => {
  const show = openShow();
  const table = new Uint32Array(show.memory.buffer, show.tables(), 22);
  const address = table[20]!;
  const length = table[21]!;
  assert.equal(length, 44 + 18 * 48000 * 4);
  show.audio();
  const wav = new Uint8Array(show.memory.buffer, address, length);
  assert.equal(Buffer.from(wav.subarray(0, 4)).toString("latin1"), "RIFF");
  assert.equal(sha(wav), "7595681940cf330bd3adbb4fb33b9f7524716db0915ff3131f72a2f1abbb3059");
});

test("the show runs to the end, and the threaded step matches the single-threaded one", () => {
  const show = openShow();
  const shared = new WebAssembly.Memory({ initial: 256, maximum: 256, shared: true });
  new Uint8Array(shared.buffer).set(new Uint8Array(show.memory.buffer, 0, 65536));
  const module = new WebAssembly.Module(readFileSync(join(DIR, "fireworks-threads.wasm")));
  const threaded = new WebAssembly.Instance(module, { env: { memory: shared } }).exports as unknown as {
    clear: () => void;
    work: (worker: number, workers: number, pack: number) => void;
  };
  show.clear();
  threaded.clear();
  const counts = new Uint32Array(show.memory.buffer, 0x524, 3);
  const table = new Uint32Array(show.memory.buffer, show.tables(), 22).slice();
  let most = 0;
  for (let frame = 0; frame < 1080; frame++) {
    show.step();
    most = Math.max(most, counts[0]!);
    assert.equal(counts[2], frame);
    if (frame >= 120) continue;
    threaded.work(0, 1, 1);
    if (frame !== 119) continue;
    show.draw();
    for (let i = 0; i < 7; i++) {
      const at = table[2 * i]!;
      const size = table[2 * i + 1]!;
      assert.equal(sha(new Uint8Array(shared.buffer, at, size).slice()), sha(new Uint8Array(show.memory.buffer, at, size)), `upload ${String(i)}`);
    }
  }
  assert.equal(most, 3607);
});

const FRAME_0 = "bc9c91931beb8c2a1157f2be984778d7f8b1625b79040dcd686765ab3311a512";
const WAV = "7595681940cf330bd3adbb4fb33b9f7524716db0915ff3131f72a2f1abbb3059";

test("fireworks.hex for AArch64 packs to one static program that verifies", (t) => {
  const file = join(DIR, "src", "aarch64", "fireworks.hex");
  ok(["fmt", "--target", "linux-aarch64", "--file", file, "--check"]);
  ok(["lint-offsets", "--target", "linux-aarch64", "--file", file]);
  ok(["lint", "--target", "linux-aarch64", "--file", file]);

  const dir = mkdtempSync(join(tmpdir(), "zero-fireworks-a64-"));
  try {
    const elf = join(dir, "fireworks");
    ok(["pack", "--file", file, "--out", elf, "--executable"]);
    const image = readFileSync(elf);
    assert.equal(image.length, 19776);

    const verify = (path: string): { status: number | null; stdout: string } =>
      runCli(["verify-elf", "--elf", path, "--project", DIR, "--layout", "standalone", "--max-bss-bytes", "268435456"]);
    const res = verify(elf);
    assert.equal(res.status, 0, res.stdout);
    const report = JSON.parse(res.stdout) as { code: string; syscalls: { syscall_name: string }[] };
    assert.equal(report.code, "verified");
    assert.deepEqual(report.syscalls.map((s) => s.syscall_name).sort(), ["exit_group", "read", "write"]);

    // The catalog routines are the published bytes.
    const project = JSON.parse(readFileSync(join(DIR, "project.json"), "utf8")) as { ranges: { range_id: string; file_offset: number; used_length: number }[] };
    const catalog = { write_all: "sys/write_all", exit: "sys/exit", read: "sys/read", particle_step: "phys/particle_step_trail_3d", pcg32: "rng/pcg32", aces: "img/tonemap_aces" };
    for (const [id, bundle] of Object.entries(catalog)) {
      const r = project.ranges.find((x) => x.range_id === id)!;
      const code = join(dir, `${id}.bin`);
      ok(["pack", "--file", join(ROOT, "catalog", `${bundle}@0.0.0`, "arm64", "code.hex"), "--out", code]);
      assert.deepEqual(image.subarray(r.file_offset, r.file_offset + r.used_length), readFileSync(code), id);
    }

    // A system call outside the three catalog routines must be refused.
    const broken = Buffer.from(image);
    broken.writeUInt32LE(0xd4000001, project.ranges.find((x) => x.range_id === "sky")!.file_offset);
    const bad = join(dir, "bad");
    writeFileSync(bad, broken);
    assert.notEqual(verify(bad).status, 0);

    if (process.platform !== "linux" || process.arch !== "arm64") {
      t.diagnostic("not run here: the program needs AArch64 Linux");
      return;
    }
    // First frame 0, end frame 1, step 1.
    const wav = join(dir, "sound.wav");
    const fd = openSync(wav, "w");
    const run = spawnSync(elf, [], { input: Buffer.from(new Uint32Array([0, 1, 1]).buffer), stdio: ["pipe", "pipe", "inherit", fd], maxBuffer: 1 << 23 });
    closeSync(fd);
    assert.equal(run.status, 0);
    assert.equal(run.stdout.length, 1080 * 1080 * 3);
    assert.equal(sha(run.stdout), FRAME_0);
    assert.equal(sha(readFileSync(wav)), WAV);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("after the show the sky empties, and the quiet city needs only view()", () => {
  const show = openShow() as Show & { view: () => void };
  const buffer = show.memory.buffer;
  const frame = new Int32Array(buffer, 0, 1);
  const counts = new Uint32Array(buffer, 0x524, 2);
  const sway = new Float32Array(buffer, 0x530, 2);
  show.clear();
  // The page starts its quiet city here, with every launch in the past.
  frame[0] = 1080;
  show.step();
  assert.deepEqual([...counts], [0, 0]);
  const rest = sha(new Uint8Array(buffer, 0x540).slice());
  let last = [...sway];
  for (let i = 0; i < 600; i++) {
    frame[0]! += 1;
    show.view();
    assert.ok(Math.hypot(sway[0]! - last[0]!, sway[1]! - last[1]!) < 2, "the camera never jumps");
    last = [...sway];
  }
  assert.equal(sha(new Uint8Array(buffer, 0x540).slice()), rest, "view() moves only the camera");
});

test("the threads setting in the address cannot start more than four workers", () => {
  const page = readFileSync(join(DIR, "index.html"), "utf8");
  const expr = /const count = (.+);\n/.exec(page)![1]!;
  const count = new Function("asked", "cores", `return ${expr};`) as (asked: number, cores: number) => number;
  for (const [text, cores, want] of [["100000", 8, 4], ["1e9", 64, 4], ["3", 2, 2], ["1", 8, 1], ["4", 8, 4], ["2.5", 8, 4], ["-3", 8, 4], ["Infinity", 8, 4], ["x", 4, 2], [null, 8, 4], [null, 1, 0]] as const) {
    assert.equal(count(Number(text), cores), want, `threads=${String(text)} on ${String(cores)} cores`);
  }
});

test("the picture fills any window, framed as in ocean-wasm, and is the plain square at 1080x1080", () => {
  const page = readFileSync(join(DIR, "index.html"), "utf8");
  const source = ["canvasSize", "frameView"].map((name) => {
    const start = page.indexOf(`function ${name}(`);
    assert.ok(start > 0, name);
    return page.slice(start, page.indexOf("\n}\n", start) + 3);
  });
  type Frame = { k: number; ox: number; oy: number; s: number };
  const { canvasSize, frameView } = new Function(`const DPR_CAP = 2; ${source.join("\n")} return { canvasSize, frameView };`)() as {
    canvasSize: (w: number, h: number, dpr: number, most: number) => [number, number];
    frameView: (w: number, h: number) => Frame;
  };
  assert.deepEqual(canvasSize(1920, 1080, 1, 8192), [1920, 1080]);
  assert.deepEqual(canvasSize(1920, 1080, 2, 8192), [3840, 2160]);
  assert.deepEqual(canvasSize(390, 844, 3, 8192), [780, 1688]);
  const [w, h] = canvasSize(5000, 2000, 2, 8192);
  assert.ok(w <= 8192 && Math.abs(w / h - 2.5) < 0.01);

  assert.deepEqual(frameView(1080, 1080), { k: 2, ox: 0, oy: 0, s: 1 });
  for (const [cw, ch] of [[1920, 1080], [3840, 2160], [780, 1688], [1024, 768], [700, 1000], [8192, 900], [400, 3000]] as const) {
    const v = frameView(cw, ch);
    // The scene is drawn at least as far as the canvas shows, and its textures stay within 8,192 pixels.
    assert.ok(1080 + v.ox >= (cw * v.k) / 2 - 0.01 && 1080 + v.oy >= (ch * v.k) / 2 - 0.01, `${String(cw)}x${String(ch)} is covered`);
    assert.ok(2240 + 2 * v.ox <= 8192 && 1800 + v.oy <= 8192);
    assert.equal(v.ox % 8 + v.oy % 8, 0);
  }
  assert.equal(frameView(3840, 2160).s, 2);
  assert.ok(!/min\(100vw/.test(page), "the canvas is not a letterboxed square");
});

test("the page loads the committed files and vercel.json allows shared memory", () => {
  const html = readFileSync(join(DIR, "index.html"), "utf8");
  for (const f of ["./fireworks.wasm", "./fireworks.wgsl", "./fireworks-threads.wasm", "./fireworks-threads-worker.js"]) {
    assert.ok(html.includes(`"${f}"`), `index.html loads ${f}`);
    readFileSync(join(DIR, f));
  }
  const config = JSON.parse(readFileSync(join(DIR, "vercel.json"), "utf8")) as { headers: { headers: { key: string; value: string }[] }[] };
  const sent = Object.fromEntries(config.headers[0]!.headers.map((h) => [h.key, h.value]));
  assert.equal(sent["Cross-Origin-Opener-Policy"], "same-origin");
  assert.equal(sent["Cross-Origin-Embedder-Policy"], "require-corp");
  const wgsl = readFileSync(join(DIR, "fireworks.wgsl"), "utf8");
  for (const [, entry] of html.matchAll(/"((?:vs|fs|cs)(?:_[a-z]+)?)"/g)) assert.ok(wgsl.includes(`fn ${entry!}(`), `fireworks.wgsl defines ${entry!}`);
});
