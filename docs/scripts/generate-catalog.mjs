import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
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

function extractIntent(markdown) {
  const lines = markdown.split(/\r?\n/);
  const paragraph = [];
  let started = false;

  let i = 0;
  for (; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!started) {
      if (!line || line.startsWith("#")) continue;
      started = true;
      paragraph.push(line);
    } else {
      if (!line || line.startsWith("#") || line.startsWith("```")) break;
      paragraph.push(line);
    }
  }

  return {
    description: paragraph.join(" ").replace(/\s+/g, " ").trim(),
    notes: lines.slice(i).join("\n").trim(),
  };
}

function parseParam(raw) {
  const slot =
    raw.reg ?? (typeof raw.index === "number" ? `#${raw.index}` : "");
  const name = raw.name ?? "";
  const kind = raw.kind ?? raw.type ?? "";
  return raw.access
    ? { slot, name, kind, access: raw.access }
    : { slot, name, kind };
}

function parseReturn(raw) {
  const slot =
    raw.reg ?? (typeof raw.index === "number" ? `#${raw.index}` : "");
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
  const details = {};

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
        const { description, notes } = extractIntent(
          existsSync(intentPath) ? readFileSync(intentPath, "utf8") : "",
        );

        const summary = description.replace(/`([^`]+)`/g, "$1");
        const builds = {};
        const arches = [];
        const rawArches = manifest.arches ?? {};

        for (const archKey of ARCH_ORDER) {
          const entry = rawArches[archKey];
          if (!entry?.contract) continue;
          const c = entry.contract;
          const abi = c.abi ?? {};
          const rawReturns = abi.returns ?? abi.results ?? [];
          const hex = readFileSync(
            join(bundleDir, archKey, "code.hex"),
            "utf8",
          );
          const preview = [];
          let byteRows = 0;
          let pendingHeader = null;
          for (const line of hex.split(/\r?\n/)) {
            const headerMatch = line.match(/^\s*([;#]\s*===.*===)\s*$/);
            if (headerMatch) {
              pendingHeader = headerMatch[1].trim();
              continue;
            }
            const match = line.match(/^\s*([0-9a-f]+):\s*([0-9a-f ]+)/i);
            if (!match) continue;
            if (pendingHeader) {
              preview.push([pendingHeader]);
              pendingHeader = null;
            }
            preview.push([match[1], match[2].trim()]);
            byteRows += 1;
            if (byteRows === 8) break;
          }
          builds[archKey] = { preview, digest: c.code_sha256 };
          arches.push({
            arch: archKey,
            target: c.target ?? "",
            profile: c.isa_profile ?? "",
            bytes: typeof c.code_bytes === "number" ? c.code_bytes : 0,
            stackBytes:
              typeof abi.stack_bytes === "number" ? abi.stack_bytes : 0,
            sideEffect: c.memory?.side_effect_class ?? "",
            termination: c.termination?.kind ?? "",
            verificationMode: c.verification_mode ?? "",
            params: (abi.params ?? []).map(parseParam),
            returns: rawReturns.map(parseReturn),
          });
        }

        details[`${domain}/${name}@${version}`] = {
          description,
          notes,
          builds,
        };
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
    const previous = byId.get(routine.id);
    if (
      !previous ||
      previous.version.localeCompare(routine.version, "en", { numeric: true }) <
        0
    ) {
      byId.set(routine.id, routine);
    }
  }

  const domains = [...domainMap.entries()]
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => a.domain.localeCompare(b.domain));

  // Only superseded bundles need a version in their public path.
  const archived = routines
    .filter((r) => byId.get(r.id) !== r)
    .map((r) => `${r.id}@${r.version}`);

  const featured = [];
  for (const id of FEATURED_IDS) {
    const found = byId.get(id);
    if (found)
      featured.push({
        ...found,
        builds: details[`${id}@${found.version}`].builds,
      });
  }

  const summaryPayload = {
    stats: {
      totalRoutines: routines.length,
      totalDomains: domains.length,
      totalBuilds,
      archCounts,
      domains,
      archived,
      featured,
    },
    initialRoutines: routines.slice(0, INITIAL_COUNT),
  };

  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "details.json"), JSON.stringify(details));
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
