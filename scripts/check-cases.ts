import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseCases } from "../src/catalog/cases.ts";
import { planCase } from "../src/catalog/case-runner.ts";

const root = process.argv[2] ?? "catalog/core";
let parsedTotal = 0;
let planned = 0;
let failed = 0;
for (const item of readdirSync(root).sort()) {
  const dir = join(root, item);
  if (!statSync(dir).isDirectory()) continue;
  const contractRaw = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
  if (!contractRaw.ok) {
    console.log(`${item}: contract JSON failed`);
    failed += 1;
    continue;
  }
  const contract = validateContract(contractRaw.value);
  if (!contract.ok) {
    console.log(`${item}: contract invalid`);
    failed += 1;
    continue;
  }
  const casesRaw = parseJson(readFileSync(join(dir, "tests/public.json"), "utf8"));
  if (!casesRaw.ok) {
    console.log(`${item}: cases JSON failed: ${casesRaw.message}`);
    failed += 1;
    continue;
  }
  const cases = parseCases(casesRaw.value, contract.value);
  if (!cases.ok) {
    console.log(`${item}: cases refused: ${cases.code}: ${cases.message}`);
    failed += 1;
    continue;
  }
  let ok = 0;
  for (const one of cases.value.cases) {
    parsedTotal += 1;
    const plan = planCase(one, contract.value);
    if (plan.ok) ok += 1;
    else {
      console.log(`${item}/${one.name}: plan refused: ${plan.code}: ${plan.message}`);
      failed += 1;
    }
  }
  planned += ok;
  console.log(`${item.padEnd(20)} ${String(ok).padStart(3)} planned / ${String(cases.value.cases.length).padStart(3)} parsed`);
}
console.log(`total parsed ${parsedTotal}, planned ${planned}, failures ${failed}`);
process.exitCode = failed === 0 ? 0 : 1;
