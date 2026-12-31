/**
 * Tests for examples/fireworks/: both wasm32 modules (format, lint, pack, validation, verification,
 * committed bytes, a run of the whole show, the soundtrack, single-thread and threaded agreement),
 * the AArch64 routines (format, lint, contracts, calls) and the page files.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
  assert.equal(most, 3469);
});

type Routine = { at: number; bytes: number; iterations: number; stack: number; calls?: string[] };

// Every routine in src/aarch64/fireworks.hex takes the show state in x0. burst and particle_step take more, below.
const ROUTINES: Record<string, Routine> = {
  step: { at: 0x0000, bytes: 112, iterations: 1, stack: 32, calls: ["sim", "grid", "stars", "advect", "settle", "trails", "lift", "glow", "fade", "view"] },
  sim: { at: 0x0080, bytes: 784, iterations: 66 * 256, stack: 32, calls: ["burst", "particle_step"] },
  grid: { at: 0x03c0, bytes: 380, iterations: 65536, stack: 0 },
  stars: { at: 0x0540, bytes: 692, iterations: 4096, stack: 16 },
  advect: { at: 0x0800, bytes: 536, iterations: 540 * 540, stack: 16 },
  settle: { at: 0x0a40, bytes: 112, iterations: 540 * 540, stack: 0 },
  trails: { at: 0x0ac0, bytes: 384, iterations: 4096 * 6, stack: 16 },
  lift: { at: 0x0c40, bytes: 460, iterations: 66 * 6, stack: 16 },
  glow: { at: 0x0e40, bytes: 760, iterations: 4096, stack: 16 },
  fade: { at: 0x1140, bytes: 148, iterations: 16, stack: 16 },
  view: { at: 0x1200, bytes: 180, iterations: 3, stack: 16 },
  burst: { at: 0x12c0, bytes: 704, iterations: 256, stack: 0 },
  particle_step: { at: 0x1580, bytes: 248, iterations: 256, stack: 0 },
  lattice: { at: 0x1680, bytes: 148, iterations: 16384, stack: 0 },
  blend: { at: 0x1740, bytes: 112, iterations: 432 * 540, stack: 0 },
};

const REGIONS = ["scratch", "arena", "stack"];
const pointer = (reg: string, name: string, access: string, span: unknown, align: number): object => ({
  reg, name, kind: "ptr", access, regions: REGIONS, span_bytes: typeof span === "number" ? { op: "const", value: span } : span, align, nullable: false,
});

function contractOf(name: string, code: Uint8Array): Record<string, unknown> {
  if (name === "particle_step") {
    const manifest = JSON.parse(readFileSync(join(ROOT, "catalog", "phys", "particle_step_trail_3d@0.0.0", "manifest.json"), "utf8")) as {
      arches: { arm64: { contract: Record<string, unknown> } };
    };
    return manifest.arches.arm64.contract;
  }
  const saved = (r: string): boolean => r === "sp" || r === "x18" || (r.startsWith("x") && Number(r.slice(1)) >= 19) || (r.startsWith("v") && Number(r.slice(1)) >= 8 && Number(r.slice(1)) <= 15);
  const registers = [...Array.from({ length: 31 }, (_, i) => `x${String(i)}`), "sp", ...Array.from({ length: 32 }, (_, i) => `v${String(i)}`)];
  const burst = name === "burst";
  return {
    schema: "zerolang-contract-v2",
    id: `fireworks/${name}`,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: `sha256:${sha(code)}`,
    code_bytes: code.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: burst
        ? [
            pointer("x0", "stars", "write", { op: "mul", a: { op: "param", reg: "x1" }, b: { op: "const", value: 64 } }, 4),
            { reg: "x1", name: "count", kind: "int", width: 64, signed: false, min: 0, max: 256 },
            pointer("x2", "settings", "read", 32, 4),
            pointer("x3", "random", "readwrite", 8, 4),
          ]
        : [pointer("x0", "state", "readwrite", 1 << 24, 16)],
      returns: [],
      clobbers: [...registers.filter((r) => !saved(r)), "flags"],
      preserves: registers.filter(saved),
      stack_bytes: ROUTINES[name]!.stack,
      stack_align: 16,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: burst ? [["x0", "x2"], ["x0", "x3"], ["x2", "x3"]] : [], writes_only_declared_params: true },
    termination: { kind: "bounded_loop", max_iterations: { op: "const", value: ROUTINES[name]!.iterations } },
  };
}

test("fireworks.hex for AArch64 holds every routine, and each one verifies", () => {
  const file = join(DIR, "src", "aarch64", "fireworks.hex");
  ok(["fmt", "--target", "linux-aarch64", "--file", file, "--check"]);
  ok(["lint-offsets", "--target", "linux-aarch64", "--file", file]);
  ok(["lint", "--target", "linux-aarch64", "--file", file]);

  const dir = mkdtempSync(join(tmpdir(), "zero-fireworks-a64-"));
  try {
    const packed = join(dir, "fireworks.bin");
    ok(["pack", "--file", file, "--out", packed]);
    const image = readFileSync(packed);
    const code = (name: string): Uint8Array => image.subarray(ROUTINES[name]!.at, ROUTINES[name]!.at + ROUTINES[name]!.bytes);

    // Nothing lives outside the table: the gaps between routines are nop.
    let end = 0;
    for (const r of Object.values(ROUTINES)) {
      for (let at = end; at < r.at; at += 4) assert.equal(image.readUInt32LE(at), 0xd503201f, `gap at ${at.toString(16)}`);
      assert.ok(end <= r.at, "routines do not overlap");
      end = r.at + r.bytes;
    }
    assert.equal(image.length, end);
    assert.equal(`sha256:${sha(code("particle_step"))}`, contractOf("particle_step", code("particle_step")).code_sha256, "the catalog routine is unchanged");

    const verify = (name: string, bytes: Uint8Array): { status: number | null; stdout: string } => {
      const contract = join(dir, `${name}.contract.json`);
      writeFileSync(contract, JSON.stringify(contractOf(name, bytes)));
      const args = ["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", Buffer.from(bytes).toString("hex"), "--contract", contract];
      const { at, calls } = ROUTINES[name]!;
      if (calls !== undefined) {
        const base = 0x401000;
        const file = join(dir, `${name}.calls.json`);
        const targets = calls.map((c) => ({ range_id: c, entry_va: base + ROUTINES[c]!.at, contract: contractOf(c, code(c)), callees: ROUTINES[c]!.calls ?? [] }));
        writeFileSync(file, JSON.stringify({ caller_range_id: name, caller_va: base + at, targets }));
        args.push("--calls", file, "--caller-va", String(base + at));
      }
      return runCli(args);
    };
    for (const name of Object.keys(ROUTINES)) {
      const res = verify(name, code(name));
      assert.equal(res.status, 0, `${name}: ${res.stdout}`);
      assert.equal((JSON.parse(res.stdout) as { code: string }).code, "verified", name);
    }

    // settle walks 540 rows of 8,640 bytes. With 4,095 rows it leaves the 16 MiB state, so it must be refused.
    const tall = Buffer.from(code("settle"));
    const rows = tall.indexOf(Buffer.from([0x9f, 0x70, 0x08, 0xf1]));
    assert.ok(rows > 0);
    tall.writeUInt32LE(0xf13ffc9f, rows);
    assert.notEqual(verify("settle", tall).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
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
