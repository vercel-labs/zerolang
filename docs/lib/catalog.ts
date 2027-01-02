import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  routinePath,
  unpackRoutine,
  type CompactRoutineTuple,
  type RoutineDetail,
  type CatalogRoutine,
  type CatalogStats,
} from "./catalog-types";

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

let routines: Map<string, CatalogRoutine> | undefined;
interface BundleDocs {
  description: string;
  notes: string;
  builds: RoutineDetail["builds"];
}

let details: Record<string, BundleDocs> | undefined;

export function catalogRoutes() {
  if (!routines) {
    const { archived } = getCatalogStats();
    const tuples: CompactRoutineTuple[] = JSON.parse(getCatalogIndexJson());
    routines = new Map(
      tuples.map((tuple) => {
        const routine = unpackRoutine(tuple);
        return [routinePath(routine, archived), routine];
      }),
    );
  }
  return routines;
}

export function getRoutine(path: string) {
  const routine = catalogRoutes().get(path);
  if (!routine) return;
  details ??= JSON.parse(
    readFileSync(join(process.cwd(), ".catalog/details.json"), "utf8"),
  ) as NonNullable<typeof details>;
  return { ...routine, ...details[`${routine.id}@${routine.version}`] };
}
