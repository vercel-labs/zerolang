import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { manifestCodeHexRelPath, validateContract } from "../src/catalog/schema.ts";
import { readBundleContractJson } from "../src/catalog/validate.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const rawRoot = process.argv[2] ?? "catalog/core";
let executed = 0;
let planned = 0;
let failed = 0;
let host = "";
for (const item of readdirSync(rawRoot).sort()) {
  const container = join(rawRoot, item);
  if (!statSync(container).isDirectory()) continue;
  const dir = existsSync(join(container, "x86_64", "code.hex")) || existsSync(join(container, "x86_64", "manifest.json"))
    ? join(container, "x86_64")
    : container;
  if (!existsSync(join(dir, "manifest.json")) && resolveV3BundleContext(dir) === null) continue;
  const contractRaw = readBundleContractJson(dir);
  const resolvedCases = resolveBundleFileOnDisk(dir, "tests/public.json");
  const casesRaw = resolvedCases !== null
    ? parseJson(readFileSync(resolvedCases.path, "utf8"))
    : { ok: false as const, message: "missing tests/public.json", offset: 0 };
  let codeRelPath: string | null = null;
  if (resolveV3BundleContext(dir) !== null) {
    codeRelPath = "code.hex";
  } else {
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { files?: Record<string, string> };
    const sealedPaths = Object.keys(manifest.files ?? {});
    codeRelPath = manifestCodeHexRelPath(sealedPaths, DEFAULT_ARCH);
  }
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
