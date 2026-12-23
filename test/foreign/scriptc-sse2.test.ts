/**
 * Foreign-compiler SSE2 scalar-double acceptance test (`pnpm run test:foreign`).
 *
 * Compiles a real numeric TypeScript routine with `scriptc build --strict`, locates its
 * emitted x86-64 symbol via `zero symbols --elf`, and checks that all currently shipped
 * static tools (`verify-leaf --profile zerolang-simd-v1`, `infer-contract --profile
 * zerolang-simd-v1`, `lint`, `fmt`, `src/coverage/map.ts` decode, and `liftX64Insn`) handle
 * the real LLVM-emitted `movsd`/`addsd`/`mulsd`/`ucomisd`/`xorpd` bytes cleanly.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildLeafCoverageMap } from "../../src/coverage/map.ts";
import { parseForeignElf, resolveElfSymbol } from "../../src/foreign/elf-symbols.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { SIMD_PROFILE } from "../../src/verify/isa-profile.ts";
import { assertLifterMatchesDecoder, liftX64Insn } from "../../src/verify/lift-x64.ts";
import { ROOT, runCli } from "../harness.ts";

const SCRIPTC_BIN = join(ROOT, "node_modules", ".bin", "scriptc");

function formatHexFile(bytes: readonly number[]): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16).map((b) => b.toString(16).padStart(2, "0"));
    lines.push(chunk.join(" "));
  }
  return lines.join("\n") + "\n";
}

test(
  "scriptc --strict x86-64 numeric routine decodes cleanly across verify-leaf, infer-contract, lint, fmt, lift, and coverage map",
  { skip: process.arch !== "x64" || process.platform !== "linux" || !existsSync(SCRIPTC_BIN) },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-scriptc-sse2-"));
    try {
      const srcPath = join(dir, "numeric.ts");
      writeFileSync(
        srcPath,
        [
          "function affine_double(x: number, y: number): number {",
          "  const a = x * y + x - y;",
          "  const b = a * 2.5 - 1.25;",
          "  return b > 0.0 ? b : 0.0;",
          "}",
          "function alt_double(x: number, y: number): number {",
          "  return (x + y) * (x - y);",
          "}",
          "const fns = [affine_double, alt_double];",
          "const n = process.argv.length;",
          "const fn = fns[n & 1]!;",
          "const out = fn(n * 1.5, n * 0.25);",
          "if (out < 0.0) process.exit(1);",
          "",
        ].join("\n"),
        "utf8",
      );
      const elfPath = join(dir, "numeric.elf");
      const build = spawnSync(SCRIPTC_BIN, ["build", "--strict", "--no-keep-llvm", srcPath, "-o", elfPath], {
        encoding: "utf8",
        cwd: ROOT,
      });
      assert.equal(build.status, 0, `scriptc build failed: ${build.stderr}\n${build.stdout}`);

      const syms = runCli(["symbols", "--elf", elfPath, "--match", "affine_double"]);
      assert.equal(syms.status, 0, syms.stderr + syms.stdout);
      const symsJson = JSON.parse(syms.stdout) as {
        ok: boolean;
        symbols: { name: string; executable: boolean; size: number }[];
      };
      assert.equal(symsJson.ok, true);
      const targetSym = symsJson.symbols.find((s) => s.executable && s.size > 0);
      assert.notEqual(targetSym, undefined, `no executable affine_double symbol found in ${syms.stdout}`);
      const symName = targetSym!.name;

      // Verify clean decode + presence of at least one SSE2 scalar-double instruction + havoc lift
      const rawElf = new Uint8Array(readFileSync(elfPath));
      const parsedElf = parseForeignElf(rawElf);
      assert.equal(parsedElf.ok, true);
      if (parsedElf.ok) {
        const resolved = resolveElfSymbol(rawElf, parsedElf.elf, symName);
        assert.equal(resolved.ok, true);
        if (resolved.ok) {
          const dec = decodeLeaf(resolved.resolved.codeBytes);
          assert.equal(dec.ok, true, `decodeLeaf failed on scriptc symbol ${symName}: ${dec.ok ? "" : dec.message}`);
          if (dec.ok) {
            const fpDoubleOps = new Set([
              "movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd",
              "ucomisd", "comisd", "cmpsd", "xorpd", "andpd", "andnpd", "orpd", "movapd", "movupd",
            ]);
            const sawDouble = dec.insns.some((i) => fpDoubleOps.has(i.opName));
            assert.equal(sawDouble, true, `expected SSE2 double op in ${symName}, got ${dec.insns.map((i) => i.opName).join(", ")}`);
            for (const insn of dec.insns) {
              assertLifterMatchesDecoder(insn, liftX64Insn(insn));
            }
          }

          // Unit-level src/coverage/map.ts decode succeeds on real scriptc alt_double (constant-free)
          const altSym = runCli(["symbols", "--elf", elfPath, "--match", "alt_double"]);
          const altList = (JSON.parse(altSym.stdout) as { symbols?: { name: string; executable: boolean; size: number }[] }).symbols ?? [];
          const altTarget = altList.find((s) => s.executable && s.size > 0);
          assert.notEqual(altTarget, undefined, `expected alt_double symbol in ${altSym.stdout}`);
          const altResolved = resolveElfSymbol(rawElf, parsedElf.elf, altTarget!.name);
          assert.equal(altResolved.ok, true);
          if (altResolved.ok) {
            const covMap = buildLeafCoverageMap(
              altResolved.resolved.codeBytes,
              "linux-x86_64",
              altTarget!.name,
              null,
              SIMD_PROFILE,
            );
            assert.equal(covMap.ok, true, `buildLeafCoverageMap failed on ${altTarget!.name}: ${covMap.ok ? "" : covMap.message}`);
          }

          // Verify lint and fmt handle the extracted hex bytes cleanly
          const hexPath = join(dir, "affine.hex");
          writeFileSync(hexPath, formatHexFile(resolved.resolved.codeBytes), "utf8");
          const fmtRes = runCli(["fmt", "--file", hexPath]);
          assert.equal(fmtRes.status, 0, `fmt failed: ${fmtRes.stderr} ${fmtRes.stdout}`);
          const lintRes = runCli(["lint", "--file", hexPath]);
          assert.equal(lintRes.status, 0, `lint failed: ${lintRes.stderr} ${lintRes.stdout}`);
        }
      }

      // verify-leaf --elf --symbol --profile zerolang-simd-v1 on affine_double (with .rodata loads)
      // and both verify-leaf + infer-contract on constant-free alt_double.
      const ver = runCli(["verify-leaf", "--elf", elfPath, "--symbol", symName, "--profile", "zerolang-simd-v1"]);
      assert.equal(ver.status, 0, `verify-leaf failed on ${symName}: ${ver.stderr} ${ver.stdout}`);

      const altSyms = runCli(["symbols", "--elf", elfPath, "--match", "alt_double"]);
      const altTarget = ((JSON.parse(altSyms.stdout) as { symbols?: { name: string; executable: boolean; size: number }[] }).symbols ?? [])
        .find((s) => s.executable && s.size > 0);
      assert.notEqual(altTarget, undefined);
      const verAlt = runCli(["verify-leaf", "--elf", elfPath, "--symbol", altTarget!.name, "--profile", "zerolang-simd-v1"]);
      assert.equal(verAlt.status, 0, `verify-leaf failed on ${altTarget!.name}: ${verAlt.stderr} ${verAlt.stdout}`);
      const infAlt = runCli(["infer-contract", "--elf", elfPath, "--symbol", altTarget!.name, "--profile", "zerolang-simd-v1"]);
      assert.equal(infAlt.status, 0, `infer-contract failed on ${altTarget!.name}: ${infAlt.stderr} ${infAlt.stdout}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
