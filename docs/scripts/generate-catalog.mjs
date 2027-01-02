import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ARCH_ORDER = ["x86_64", "arm64", "wasm32", "wasm64"];
const FEATURED_IDS = [
  "utf8/is_boundary",
  "hash/crc32_ieee",
  "crypto/chacha20_qr",
  "http/content_length_parse",
];
const INITIAL_COUNT = 50;

const scriptDir = dirname(fileURLToPath(import.meta.url));
const docsRoot = dirname(scriptDir);
const catalogDir = existsSync(join(docsRoot, "../catalog"))
  ? join(docsRoot, "../catalog")
  : join(docsRoot, "catalog");
const outDir = join(docsRoot, ".catalog");

function extractSummary(markdown) {
  const lines = markdown.split(/\r?\n/);
  const paragraph = [];
  let started = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!started) {
      if (!line || line.startsWith("#")) continue;
      started = true;
      paragraph.push(line);
    } else {
      if (!line || line.startsWith("#") || line.startsWith("```")) break;
      paragraph.push(line);
    }
  }

  return paragraph
    .join(" ")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

function parseParam(raw) {
  const slot = raw.reg ?? (typeof raw.index === "number" ? `#${raw.index}` : "");
  const name = raw.name ?? "";
  const kind = raw.kind ?? raw.type ?? "";
  return raw.access ? { slot, name, kind, access: raw.access } : { slot, name, kind };
}

function parseReturn(raw) {
  const slot = raw.reg ?? (typeof raw.index === "number" ? `#${raw.index}` : "");
  const name = raw.name ?? "";
  const kind = raw.kind ?? raw.type ?? "";
  return { slot, name, kind };
}

function packRoutine(routine) {
  return [
    routine.domain,
    routine.name,
    routine.version,
    routine.summary,
    routine.arches.map((a) => [
      a.arch,
      a.target,
      a.profile,
      a.bytes,
      a.stackBytes,
      a.sideEffect,
      a.termination,
      a.verificationMode,
      a.params.map((p) =>
        p.access
          ? `${p.slot}|${p.name}|${p.kind}|${p.access}`
          : `${p.slot}|${p.name}|${p.kind}`,
      ),
      a.returns.map((r) => `${r.slot}|${r.name}|${r.kind}`),
    ]),
  ];
}

function generate() {
  const startedAt = performance.now();
  const routines = [];

  if (existsSync(catalogDir)) {
    const areaEntries = readdirSync(catalogDir, { withFileTypes: true }).sort(
      (a, b) => a.name.localeCompare(b.name),
    );

    for (const areaEntry of areaEntries) {
      if (!areaEntry.isDirectory() || areaEntry.name.startsWith(".")) continue;
      const areaDir = join(catalogDir, areaEntry.name);
      const bundleEntries = readdirSync(areaDir, { withFileTypes: true }).sort(
        (a, b) => a.name.localeCompare(b.name),
      );

      for (const bundleEntry of bundleEntries) {
        if (!bundleEntry.isDirectory() || bundleEntry.name.startsWith(".")) {
          continue;
        }
        const bundleDir = join(areaDir, bundleEntry.name);
        const manifestPath = join(bundleDir, "manifest.json");
        if (!existsSync(manifestPath)) continue;

        const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
        const domain = manifest.area ?? areaEntry.name;
        const name = manifest.name ?? bundleEntry.name.split("@")[0];
        const version = manifest.version ?? "0.0.0";

        const intentPath = join(bundleDir, "intent.md");
        const summary = existsSync(intentPath)
          ? extractSummary(readFileSync(intentPath, "utf8"))
          : "";

        const arches = [];
        const rawArches = manifest.arches ?? {};

        for (const archKey of ARCH_ORDER) {
          const entry = rawArches[archKey];
          if (!entry?.contract) continue;
          const c = entry.contract;
          const abi = c.abi ?? {};
          const rawReturns = abi.returns ?? abi.results ?? [];
          arches.push({
            arch: archKey,
            target: c.target ?? "",
            profile: c.isa_profile ?? "",
            bytes: typeof c.code_bytes === "number" ? c.code_bytes : 0,
            stackBytes: typeof abi.stack_bytes === "number" ? abi.stack_bytes : 0,
            sideEffect: c.memory?.side_effect_class ?? "",
            termination: c.termination?.kind ?? "",
            verificationMode: c.verification_mode ?? "",
            params: (abi.params ?? []).map(parseParam),
            returns: rawReturns.map(parseReturn),
          });
        }

        routines.push({
          id: `${domain}/${name}`,
          domain,
          name,
          version,
          summary,
          arches,
        });
      }
    }
  }

  const domainMap = new Map();
  const archCounts = { x86_64: 0, arm64: 0, wasm32: 0, wasm64: 0 };
  let totalBuilds = 0;
  const byId = new Map();

  for (const routine of routines) {
    domainMap.set(routine.domain, (domainMap.get(routine.domain) ?? 0) + 1);
    for (const a of routine.arches) {
      archCounts[a.arch] += 1;
      totalBuilds += 1;
    }
    byId.set(routine.id, routine);
  }

  const domains = [...domainMap.entries()]
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => a.domain.localeCompare(b.domain));

  const topDomains = [...domains]
    .sort((a, b) => b.count - a.count || a.domain.localeCompare(b.domain))
    .slice(0, 12);

  const featured = [];
  for (const id of FEATURED_IDS) {
    const found = byId.get(id);
    if (found) featured.push(found);
  }

  const summaryPayload = {
    stats: {
      totalRoutines: routines.length,
      totalDomains: domains.length,
      totalBuilds,
      archCounts,
      domains,
      topDomains,
      featured,
    },
    initialRoutines: routines.slice(0, INITIAL_COUNT),
  };

  mkdirSync(outDir, { recursive: true });
  writeFileSync(
    join(outDir, "summary.json"),
    JSON.stringify(summaryPayload),
    "utf8",
  );
  writeFileSync(
    join(outDir, "index.json"),
    JSON.stringify(routines.map(packRoutine)),
    "utf8",
  );

  const elapsed = (performance.now() - startedAt).toFixed(1);
  console.log(
    `[catalog] generated ${routines.length} routines across ${domains.length} domains in ${elapsed}ms`,
  );
}

generate();
