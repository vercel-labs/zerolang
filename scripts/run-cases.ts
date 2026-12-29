import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { manifestCodeHexRelPath, validateContract } from "../src/catalog/schema.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const rawRoot = process.argv[2] ?? "catalog/core";
const root = existsSync(join(rawRoot, "x86_64")) && !existsSync(join(rawRoot, "manifest.json"))
  ? join(rawRoot, "x86_64")
  : rawRoot;
let executed = 0;
let planned = 0;
let failed = 0;
let host = "";
for (const item of readdirSync(root).sort()) {
  const dir = join(root, item);
  if (!statSync(dir).isDirectory()) continue;
  if (!existsSync(join(dir, "manifest.json"))) continue;
  const contractRaw = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
  const resolvedCases = resolveBundleFileOnDisk(dir, "tests/public.json");
  const casesRaw = resolvedCases !== null
    ? parseJson(readFileSync(resolvedCases.path, "utf8"))
    : { ok: false as const, message: "missing tests/public.json", offset: 0 };
  // A v2 bundle keeps its bytes at `src/x86_64/<name>.hex`; the legacy layout at `x86_64/code.hex`.
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { files?: Record<string, string> };
  const sealedPaths = Object.keys(manifest.files ?? {});
  const codeRelPath = manifestCodeHexRelPath(sealedPaths, DEFAULT_ARCH);
  if (codeRelPath === null) {
    console.log(`${item.padEnd(20)} skipped: no x86-64 code in this bundle`);
    continue;
  }
  const codePath = join(dir, codeRelPath);
  if (!existsSync(codePath)) {
    console.log(`${item}: missing ${codeRelPath}`);
    failed += 1;
    continue;
  }
  const codeRaw = parseHexInput(readFileSync(codePath, "utf8"));
  if (!contractRaw.ok || !casesRaw.ok || !codeRaw.ok) {
    console.log(`${item}: input refused`);
    failed += 1;
    continue;
  }
  const contract = validateContract(contractRaw.value);
  if (!contract.ok) {
    console.log(`${item}: contract invalid`);
    failed += 1;
    continue;
  }
  const report = runPublicCases(contract.value.id, codeRaw.bytes, casesRaw.value, "linux-x86_64", contract.value);
  host = report.host;
  executed += report.executed;
  failed += report.failed;
  planned += report.cases.length;
  console.log(
    `${item.padEnd(20)} executed ${String(report.executed).padStart(3)} / ${String(report.cases.length).padStart(3)}  failed ${String(report.failed).padStart(2)}  unsupported ${String(report.skipped).padStart(2)}`,
  );
  for (const c of report.cases) {
    if (!c.ok) console.log(`   ${c.name}: ${c.detail}`);
  }
}
console.log(`total executed ${executed} / ${planned}, failed ${failed}${host === "" ? "" : ", host " + host}`);
process.exitCode = failed === 0 ? 0 : 1;
