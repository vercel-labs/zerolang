import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { CatalogRoutine, CatalogStats } from "./catalog-types";

interface CatalogSummaryFile {
  stats: CatalogStats;
  initialRoutines: CatalogRoutine[];
}

let cachedSummary: CatalogSummaryFile | null = null;
let cachedIndexJson: string | null = null;

function readSummary(): CatalogSummaryFile {
  if (cachedSummary) return cachedSummary;
  const raw = readFileSync(
    join(process.cwd(), ".catalog/summary.json"),
    "utf8",
  );
  cachedSummary = JSON.parse(raw) as CatalogSummaryFile;
  return cachedSummary;
}

export function getCatalogStats(): CatalogStats {
  return readSummary().stats;
}

export function getInitialCatalogRoutines(): CatalogRoutine[] {
  return readSummary().initialRoutines;
}

export function getCatalogIndexJson(): string {
  if (cachedIndexJson) return cachedIndexJson;
  cachedIndexJson = readFileSync(
    join(process.cwd(), ".catalog/index.json"),
    "utf8",
  );
  return cachedIndexJson;
}
