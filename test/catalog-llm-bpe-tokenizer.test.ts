import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(import.meta.dirname ?? ".", "..");
const CLI = join(ROOT, "src", "cli.ts");
const ZERO_BIN = process.env.ZERO_BIN;
const Z3_AVAILABLE = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

const ROUTINES = ["bpe_pretok_next", "bpe_merge_step"] as const;

// Ground-truth oracle generated directly from Hugging Face `tokenizers` 1.0.1
// (`ByteLevel(add_prefix_space=False, use_regex=True)` + rank-ordered `models.BPE`)
// over 37 code, whitespace, indentation, contraction, and punctuation strings.
const HF_MERGES: readonly (readonly [number, number, number])[] = [[32,32,256],[256,256,257],[257,257,258],[105,110,259],[116,104,260],[101,114,261],[114,101,262],[111,110,263],[97,110,264],[116,101,265],[100,101,266],[266,102,267],[262,116,268],[268,117,269],[269,114,270],[270,110,271],[32,271,272],[32,259,273],[260,101,274],[102,111,275],[275,114,276],[32,276,277],[32,120,278],[61,61,279],[33,61,280],[45,62,281],[47,47,282],[10,10,283],[39,116,284],[39,115,285],[39,262,286],[48,48,287],[49,50,288],[288,51,289]];

const HF_ORACLE_CASES: readonly { readonly text: string; readonly hf_ids: readonly number[] }[] = [
  {
    "text": "",
    "hf_ids": []
  },
  {
    "text": " ",
    "hf_ids": [
      32
    ]
  },
  {
    "text": "  ",
    "hf_ids": [
      256
    ]
  },
  {
    "text": "   ",
    "hf_ids": [
      256,
      32
    ]
  },
  {
    "text": "    ",
    "hf_ids": [
      257
    ]
  },
  {
    "text": "     ",
    "hf_ids": [
      257,
      32
    ]
  },
  {
    "text": "\n",
    "hf_ids": [
      10
    ]
  },
  {
    "text": "\n\n",
    "hf_ids": [
      283
    ]
  },
  {
    "text": "\t\t",
    "hf_ids": [
      9,
      9
    ]
  },
  {
    "text": "\r\n",
    "hf_ids": [
      13,
      10
    ]
  },
  {
    "text": " a",
    "hf_ids": [
      32,
      97
    ]
  },
  {
    "text": "  a",
    "hf_ids": [
      32,
      32,
      97
    ]
  },
  {
    "text": "   a",
    "hf_ids": [
      256,
      32,
      97
    ]
  },
  {
    "text": "    a",
    "hf_ids": [
      256,
      32,
      32,
      97
    ]
  },
  {
    "text": "    def foo(x: int) -> int:\n",
    "hf_ids": [
      256,
      32,
      32,
      267,
      32,
      275,
      111,
      40,
      120,
      58,
      273,
      116,
      41,
      32,
      281,
      273,
      116,
      58,
      10
    ]
  },
  {
    "text": "def foo(x):\n    return x + 1  # don't\n",
    "hf_ids": [
      267,
      32,
      275,
      111,
      40,
      120,
      41,
      58,
      10,
      256,
      32,
      272,
      278,
      32,
      43,
      32,
      49,
      32,
      32,
      35,
      32,
      100,
      263,
      284,
      10
    ]
  },
  {
    "text": "if (a != b && c == 0) { x = 12345; }\n",
    "hf_ids": [
      105,
      102,
      32,
      40,
      97,
      32,
      280,
      32,
      98,
      32,
      38,
      38,
      32,
      99,
      32,
      279,
      32,
      48,
      41,
      32,
      123,
      278,
      32,
      61,
      32,
      289,
      52,
      53,
      59,
      32,
      125,
      10
    ]
  },
  {
    "text": "I'm sure you'll see they've won't it's we're I'd",
    "hf_ids": [
      73,
      39,
      109,
      32,
      115,
      117,
      262,
      32,
      121,
      111,
      117,
      39,
      108,
      108,
      32,
      115,
      101,
      101,
      32,
      274,
      121,
      39,
      118,
      101,
      32,
      119,
      263,
      284,
      32,
      105,
      116,
      285,
      32,
      119,
      101,
      286,
      32,
      73,
      39,
      100
    ]
  },
  {
    "text": "a's b't c're d've e'm f'll g'd 's 't 're 've 'm 'll 'd",
    "hf_ids": [
      97,
      285,
      32,
      98,
      284,
      32,
      99,
      286,
      32,
      100,
      39,
      118,
      101,
      32,
      101,
      39,
      109,
      32,
      102,
      39,
      108,
      108,
      32,
      103,
      39,
      100,
      32,
      39,
      115,
      32,
      39,
      116,
      32,
      39,
      262,
      32,
      39,
      118,
      101,
      32,
      39,
      109,
      32,
      39,
      108,
      108,
      32,
      39,
      100
    ]
  },
  {
    "text": "  \n\n    return 0;\t  \n",
    "hf_ids": [
      256,
      283,
      256,
      32,
      272,
      32,
      48,
      59,
      9,
      256,
      10
    ]
  },
  {
    "text": "fn main() -> Result<(), Error> { let x = 0x1a2b; }",
    "hf_ids": [
      102,
      110,
      32,
      109,
      97,
      259,
      40,
      41,
      32,
      281,
      32,
      82,
      101,
      115,
      117,
      108,
      116,
      60,
      40,
      41,
      44,
      32,
      69,
      114,
      114,
      111,
      114,
      62,
      32,
      123,
      32,
      108,
      101,
      116,
      278,
      32,
      61,
      32,
      48,
      120,
      49,
      97,
      50,
      98,
      59,
      32,
      125
    ]
  },
  {
    "text": "   foo   bar   baz   ",
    "hf_ids": [
      256,
      32,
      275,
      111,
      256,
      32,
      98,
      97,
      114,
      256,
      32,
      98,
      97,
      122,
      256,
      32
    ]
  },
  {
    "text": "a\tb\nc\rd e",
    "hf_ids": [
      97,
      9,
      98,
      10,
      99,
      13,
      100,
      32,
      101
    ]
  },
  {
    "text": "\t   x\n  \t y\n\n",
    "hf_ids": [
      9,
      256,
      278,
      10,
      256,
      9,
      32,
      121,
      283
    ]
  },
  {
    "text": "foo_bar_baz 123_456 == != <= >= -> => ::",
    "hf_ids": [
      275,
      111,
      95,
      98,
      97,
      114,
      95,
      98,
      97,
      122,
      32,
      289,
      95,
      52,
      53,
      54,
      32,
      279,
      32,
      280,
      32,
      60,
      61,
      32,
      62,
      61,
      32,
      281,
      32,
      61,
      62,
      32,
      58,
      58
    ]
  },
  {
    "text": "   123   456   ",
    "hf_ids": [
      256,
      32,
      289,
      256,
      32,
      52,
      53,
      54,
      256,
      32
    ]
  },
  {
    "text": "'''\"\"\"// /* */ /** doc */",
    "hf_ids": [
      39,
      39,
      39,
      34,
      34,
      34,
      282,
      32,
      47,
      42,
      32,
      42,
      47,
      32,
      47,
      42,
      42,
      32,
      100,
      111,
      99,
      32,
      42,
      47
    ]
  },
  {
    "text": "a b c",
    "hf_ids": [
      97,
      32,
      98,
      32,
      99
    ]
  },
  {
    "text": "a  b  c",
    "hf_ids": [
      97,
      32,
      32,
      98,
      32,
      32,
      99
    ]
  },
  {
    "text": "a   b   c",
    "hf_ids": [
      97,
      256,
      32,
      98,
      256,
      32,
      99
    ]
  },
  {
    "text": "'x' 'ab' 're' 'r' 'v' 'l' '",
    "hf_ids": [
      39,
      120,
      39,
      32,
      39,
      97,
      98,
      39,
      32,
      39,
      262,
      39,
      32,
      39,
      114,
      39,
      32,
      39,
      118,
      39,
      32,
      39,
      108,
      39,
      32,
      39
    ]
  },
  {
    "text": " \n",
    "hf_ids": [
      32,
      10
    ]
  },
  {
    "text": "\n ",
    "hf_ids": [
      10,
      32
    ]
  },
  {
    "text": "  \n ",
    "hf_ids": [
      256,
      10,
      32
    ]
  },
  {
    "text": " \n  x",
    "hf_ids": [
      32,
      10,
      32,
      278
    ]
  },
  {
    "text": "x   ",
    "hf_ids": [
      120,
      256,
      32
    ]
  },
  {
    "text": "x   \n",
    "hf_ids": [
      120,
      256,
      32,
      10
    ]
  }
];

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const cmd = ZERO_BIN ? ZERO_BIN : process.execPath;
  const argv = ZERO_BIN ? [...args] : [CLI, ...args];
  const res = spawnSync(cmd, argv, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function instantiateWasm(routine: (typeof ROUTINES)[number]): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "llm", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse wasm32 hex for ${routine}`);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(parsed.bytes)));
}

describe("catalog/llm BPE tokenizer (bpe_pretok_next + bpe_merge_step)", () => {
  it("validates, verifies, and executes all public cases across x86_64, arm64, and wasm32", () => {
    for (const routine of ROUTINES) {
      const base = join("catalog", "llm", `${routine}@0.0.0`);
      const val = runCli(["catalog", "validate", "--dir", base, "--json"]);
      assert.equal(val.status, 0, `catalog validate failed for ${routine}: ${val.stdout}${val.stderr}`);
      const valJson = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(valJson.ok, true);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const ver = runCli(["catalog", "verify", "--dir", join(base, arch), "--json"]);
        assert.equal(ver.status, 0, `catalog verify failed for ${routine}/${arch}: ${ver.stdout}${ver.stderr}`);
        const verJson = JSON.parse(ver.stdout) as {
          ok: boolean;
          cases?: { executed: number; skipped: number; failed: number };
        };
        assert.equal(verJson.ok, true, `catalog verify returned ok=false for ${routine}/${arch}`);
        assert.equal(verJson.cases?.failed ?? 0, 0, `failed cases for ${routine}/${arch}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((verJson.cases?.executed ?? 0) > 0, `expected executed cases for ${routine}/${arch}`);
          assert.equal(verJson.cases?.skipped ?? 0, 0, `expected zero skipped cases for ${routine}/${arch}`);
        }
      }
    }
  });

  it("matches Hugging Face tokenizers 1.0.1 bit-for-bit on all 37 code/whitespace/contraction strings", () => {
    const preInst = instantiateWasm("bpe_pretok_next");
    const mrgInst = instantiateWasm("bpe_merge_step");
    const preFn = preInst.exports.bpe_pretok_next as (buf: number, len: number) => number;
    const mrgFn = mrgInst.exports.bpe_merge_step as (toks: number, nToks: number, merges: number, nMerges: number) => number;
    const preMem = new Uint8Array((preInst.exports.memory as WasmMemoryLike).buffer);
    const mrgU32 = new Uint32Array((mrgInst.exports.memory as WasmMemoryLike).buffer);

    const mergeWordOff = 4096; // byte offset 16384
    for (let r = 0; r < HF_MERGES.length; r++) {
      const rule = HF_MERGES[r]!;
      mrgU32[mergeWordOff + r * 3 + 0] = rule[0];
      mrgU32[mergeWordOff + r * 3 + 1] = rule[1];
      mrgU32[mergeWordOff + r * 3 + 2] = rule[2];
    }

    for (const c of HF_ORACLE_CASES) {
      const bytes = Buffer.from(c.text, "utf8");
      preMem.set(bytes, 0);
      const gotIds: number[] = [];
      let pos = 0;
      while (pos < bytes.length) {
        const pieceLen = preFn(pos, bytes.length - pos);
        assert.ok(pieceLen > 0 && pos + pieceLen <= bytes.length, `invalid pieceLen=${pieceLen} on ${JSON.stringify(c.text)}`);
        let n = pieceLen;
        for (let i = 0; i < n; i++) {
          mrgU32[i] = bytes[pos + i]!;
        }
        while (true) {
          const next = mrgFn(0, n, mergeWordOff * 4, HF_MERGES.length);
          assert.ok(next <= n, `bpe_merge_step grew length from ${n} to ${next}`);
          if (next === n) break;
          n = next;
        }
        for (let i = 0; i < n; i++) {
          gotIds.push(mrgU32[i]!);
        }
        pos += pieceLen;
      }
      assert.deepEqual(gotIds, c.hf_ids, `HF tokenizers mismatch on ${JSON.stringify(c.text)}`);
    }
  });

  it("qualifies both routines with full-tier x86_64, arm64, and wasm32 coverage", () => {
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of ROUTINES) {
      assert.equal(qualIds.has(`llm/${routine}`), true, `llm/${routine} must be qualified`);
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-bpe-tamper-"));
    try {
      const dst = join(tmp, "bpe_pretok_next@0.0.0");
      cpSync(join(ROOT, "catalog", "llm", "bpe_pretok_next@0.0.0"), dst, { recursive: true });
      const specPath = join(dst, "x86_64", "spec.json");
      writeFileSync(specPath, readFileSync(specPath, "utf8") + "\n ");
      const res = runCli(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(res.status, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 6 bundles live with Z3 when available", { skip: !Z3_AVAILABLE }, () => {
    const tmp = mkdtempSync(join(tmpdir(), "zero-llm-bpe-"));
    try {
      for (const routine of ROUTINES) {
        const base = join(ROOT, "catalog", "llm", `${routine}@0.0.0`);
        const manifest = JSON.parse(readFileSync(join(base, "manifest.json"), "utf8")) as {
          arches: {
            x86_64: { contract: Record<string, unknown> };
            arm64: { contract: Record<string, unknown> & { isa_profile: string } };
            wasm32: { contract: { export: string } };
          };
        };

        const cX64 = join(tmp, `${routine}-x64-contract.json`);
        writeFileSync(cX64, JSON.stringify(manifest.arches.x86_64.contract));
        const resX64 = runCli([
          "prove", "--target", "linux-x86_64",
          "--hex", join(base, "x86_64", "code.hex"),
          "--contract", cX64,
          "--spec", join(base, "x86_64", "spec.json"),
          "--hints", join(base, "x86_64", "proof.json"),
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--no-cache", "--json",
        ]);
        assert.equal(resX64.status, 0, `prove failed for ${routine}/x86_64: ${resX64.stdout}${resX64.stderr}`);
        assert.equal((JSON.parse(resX64.stdout) as { verdict: string }).verdict, "PROVED");

        const cArm = join(tmp, `${routine}-arm64-contract.json`);
        writeFileSync(cArm, JSON.stringify(manifest.arches.arm64.contract));
        const resArm = runCli([
          "prove", "--target", "linux-aarch64",
          "--profile", manifest.arches.arm64.contract.isa_profile,
          "--hex", join(base, "arm64", "code.hex"),
          "--contract", cArm,
          "--spec", join(base, "arm64", "spec.json"),
          "--hints", join(base, "arm64", "proof.json"),
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--no-cache", "--json",
        ]);
        assert.equal(resArm.status, 0, `prove failed for ${routine}/arm64: ${resArm.stdout}${resArm.stderr}`);
        assert.equal((JSON.parse(resArm.stdout) as { verdict: string }).verdict, "PROVED");

        const wParsed = parseHexInput(readFileSync(join(base, "wasm32", "code.hex"), "utf8"));
        assert.equal(wParsed.ok, true);
        const wPath = join(tmp, `${routine}.wasm`);
        writeFileSync(wPath, Buffer.from(wParsed.bytes));
        const resWasm = runCli([
          "prove", "--target", "wasm32",
          "--wasm", wPath,
          "--func", manifest.arches.wasm32.contract.export,
          "--spec", join(base, "wasm32", "spec.json"),
          "--hints", join(base, "wasm32", "proof.json"),
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--no-cache", "--json",
        ]);
        assert.equal(resWasm.status, 0, `prove failed for ${routine}/wasm32: ${resWasm.stdout}${resWasm.stderr}`);
        assert.equal((JSON.parse(resWasm.stdout) as { verdict: string }).verdict, "PROVED");
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
