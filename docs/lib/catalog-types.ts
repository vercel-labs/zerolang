export type CatalogArchKey = "x86_64" | "arm64" | "wasm32" | "wasm64";

export const CATALOG_ARCH_ORDER: readonly CatalogArchKey[] = [
  "x86_64",
  "arm64",
  "wasm32",
  "wasm64",
];

export const CATALOG_ARCH_LABELS: Record<CatalogArchKey, string> = {
  x86_64: "x86-64",
  arm64: "AArch64",
  wasm32: "wasm32",
  wasm64: "wasm64",
};

export interface CatalogParam {
  slot: string;
  name: string;
  kind: string;
  access?: string;
}

export interface CatalogReturn {
  slot: string;
  name: string;
  kind: string;
}

export interface CatalogArchContract {
  arch: CatalogArchKey;
  target: string;
  profile: string;
  bytes: number;
  stackBytes: number;
  sideEffect: string;
  termination: string;
  verificationMode: string;
  params: CatalogParam[];
  returns: CatalogReturn[];
}

export interface CatalogRoutine {
  id: string;
  domain: string;
  name: string;
  version: string;
  summary: string;
  arches: CatalogArchContract[];
}

export interface CatalogDomainStat {
  domain: string;
  count: number;
}

export interface CatalogStats {
  totalRoutines: number;
  totalDomains: number;
  totalBuilds: number;
  archCounts: Record<CatalogArchKey, number>;
  domains: CatalogDomainStat[];
  archived: string[];
  featured: RoutineDetail[];
}

export type BuildPreviewLine =
  | [offset: string, hex: string]
  | [section: string];

export interface BuildDetail {
  preview: BuildPreviewLine[];
  digest: string;
}

export interface RoutineDetail extends CatalogRoutine {
  builds: Partial<Record<CatalogArchKey, BuildDetail>>;
}

export function routinePath(routine: CatalogRoutine, archived: string[]) {
  const key = `${routine.id}@${routine.version}`;
  // Dotted paths bypass the site's language routing as static files.
  return archived.includes(key)
    ? `${routine.id}-v${routine.version.replaceAll(".", "-")}`
    : routine.id;
}

export type CompactArchTuple = [
  arch: CatalogArchKey,
  target: string,
  profile: string,
  bytes: number,
  stackBytes: number,
  sideEffect: string,
  termination: string,
  verificationMode: string,
  params: string[],
  returns: string[],
];

export type CompactRoutineTuple = [
  domain: string,
  name: string,
  version: string,
  summary: string,
  arches: CompactArchTuple[],
];

export function packRoutine(routine: CatalogRoutine): CompactRoutineTuple {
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
        p.access ? `${p.slot}|${p.name}|${p.kind}|${p.access}` : `${p.slot}|${p.name}|${p.kind}`,
      ),
      a.returns.map((r) => `${r.slot}|${r.name}|${r.kind}`),
    ]),
  ];
}

export function unpackRoutine(tuple: CompactRoutineTuple): CatalogRoutine {
  const [domain, name, version, summary, arches] = tuple;
  return {
    id: `${domain}/${name}`,
    domain,
    name,
    version,
    summary,
    arches: arches.map(
      ([
        arch,
        target,
        profile,
        bytes,
        stackBytes,
        sideEffect,
        termination,
        verificationMode,
        params,
        returns,
      ]) => ({
        arch,
        target,
        profile,
        bytes,
        stackBytes,
        sideEffect,
        termination,
        verificationMode,
        params: params.map((raw) => {
          const [slot = "", pName = "", kind = "", access] = raw.split("|");
          return access ? { slot, name: pName, kind, access } : { slot, name: pName, kind };
        }),
        returns: returns.map((raw) => {
          const [slot = "", rName = "", kind = ""] = raw.split("|");
          return { slot, name: rName, kind };
        }),
      }),
    ),
  };
}

export function formatByteRange(arches: readonly CatalogArchContract[]): string {
  if (arches.length === 0) return "0 B";
  let min = arches[0].bytes;
  let max = arches[0].bytes;
  for (let i = 1; i < arches.length; i++) {
    const b = arches[i].bytes;
    if (b < min) min = b;
    if (b > max) max = b;
  }
  return min === max ? `${min} B` : `${min}–${max} B`;
}

export function formatSignature(contract: CatalogArchContract | undefined): string {
  if (!contract) return "()";
  const params = contract.params
    .map((p) => {
      const typeLabel = p.access ? `${p.kind} ${p.access}` : p.kind;
      return `${p.name}: ${typeLabel}`;
    })
    .join(", ");
  const returns =
    contract.returns.length > 0
      ? contract.returns.map((r) => `${r.name}: ${r.kind}`).join(", ")
      : "void";
  return `(${params}) -> ${returns}`;
}

export function formatTermination(kind: string): string {
  switch (kind) {
    case "straight_line":
      return "straight-line";
    case "bounded_loop":
      return "bounded loop";
    case "nested_bounded_loop":
      return "nested bounded loop";
    case "os_blocking":
      return "OS blocking";
    default:
      return kind.replaceAll("_", " ");
  }
}

export function formatSideEffect(effect: string): string {
  if (effect.startsWith("syscall:")) {
    return effect;
  }
  return effect.replaceAll("_", " ");
}
