"use client";

import Link from "next/link";
import { useEffect, useMemo, useState, useRef } from "react";
import {
  CATALOG_ARCH_LABELS,
  CATALOG_ARCH_ORDER,
  type CatalogArchKey,
  type CatalogRoutine,
  type CatalogStats,
  type CompactRoutineTuple,
  formatByteRange,
  formatSideEffect,
  routinePath,
  unpackRoutine,
} from "@/lib/catalog-types";
import c from "./catalog.module.css";
import { CatalogRowsSkeleton } from "./skeletons";

function SelectChevron() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M4 6.25 8 10.25 12 6.25" />
    </svg>
  );
}

interface IndexedRoutine {
  routine: CatalogRoutine;
  idLower: string;
  nameLower: string;
  domainLower: string;
  searchText: string;
}

const PAGE_SIZE = 50;
const EFFECTS = [
  "pure",
  "mem_write",
  "stateful_arena",
  "syscall",
  "atomic_wait",
];

function indexRoutine(routine: CatalogRoutine): IndexedRoutine {
  const parts: string[] = [
    `${routine.id}@${routine.version}`,
    routine.domain,
    routine.name,
    routine.version,
    routine.summary,
  ];
  for (const a of routine.arches) {
    parts.push(
      a.arch,
      CATALOG_ARCH_LABELS[a.arch],
      a.target,
      a.profile,
      a.sideEffect,
      a.termination,
    );
    for (const p of a.params) {
      parts.push(p.name, p.kind, p.slot);
    }
    for (const r of a.returns) {
      parts.push(r.name, r.kind, r.slot);
    }
  }
  return {
    routine,
    idLower: routine.id.toLowerCase(),
    nameLower: routine.name.toLowerCase(),
    domainLower: routine.domain.toLowerCase(),
    searchText: parts.join(" ").toLowerCase(),
  };
}

function matchesEffect(sideEffect: string, filter: string): boolean {
  if (!filter) return true;
  if (filter === "syscall") {
    return sideEffect.startsWith("syscall:");
  }
  return sideEffect === filter;
}

function scoreRoutine(item: IndexedRoutine, terms: string[]): number {
  let score = 0;
  for (const term of terms) {
    if (!item.searchText.includes(term)) return -1;
    if (item.idLower === term || item.nameLower === term) {
      score += 100;
    } else if (
      item.idLower.startsWith(term) ||
      item.nameLower.startsWith(term)
    ) {
      score += 60;
    } else if (item.domainLower === term) {
      score += 50;
    } else if (item.nameLower.includes(term)) {
      score += 30;
    } else if (item.domainLower.includes(term)) {
      score += 20;
    } else {
      score += 5;
    }
  }
  return score;
}

interface CatalogBrowserProps {
  stats: CatalogStats;
  initialRoutines: CatalogRoutine[];
  docsCatalogHref: string;
  catalogHref: string;
}

export function CatalogBrowser({
  stats,
  initialRoutines,
  docsCatalogHref,
  catalogHref,
}: CatalogBrowserProps) {
  const [routines, setRoutines] = useState<IndexedRoutine[]>(() =>
    initialRoutines.map(indexRoutine),
  );
  const [fullLoaded, setFullLoaded] = useState(false);
  const [loadError, setLoadError] = useState(false);

  const [query, setQuery] = useState("");
  const [domain, setDomain] = useState("");
  const [target, setTarget] = useState<CatalogArchKey | "">("");
  const [effect, setEffect] = useState("");
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);
  const search = useRef<HTMLInputElement>(null);
  const results = useRef<HTMLDivElement>(null);
  const header = useRef<HTMLElement>(null);

  useEffect(() => {
    function navigate(event: KeyboardEvent) {
      if (
        event.ctrlKey ||
        event.metaKey ||
        event.altKey ||
        event.defaultPrevented
      )
        return;
      const focused = document.activeElement;
      if (
        event.key === "/" &&
        !focused?.matches("input, textarea, select, [contenteditable]")
      ) {
        event.preventDefault();
        search.current?.focus();
        return;
      }
      if (focused !== search.current && !results.current?.contains(focused))
        return;
      const links = Array.from(results.current?.querySelectorAll("a") ?? []);
      if (event.key === "Enter" && focused === search.current) {
        links[0]?.click();
        return;
      }
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      event.preventDefault();
      const index = links.findIndex((link) => link === focused);
      const next = index + (event.key === "ArrowDown" ? 1 : -1);
      if (next < 0) search.current?.focus();
      else links[next]?.focus();
    }
    document.addEventListener("keydown", navigate);
    return () => document.removeEventListener("keydown", navigate);
  }, []);

  const [urlInitialized, setUrlInitialized] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("q") ?? "";
    const d = params.get("domain") ?? "";
    const t = params.get("target") ?? "";
    const e = params.get("effect") ?? "";
    if (q) setQuery(q);
    if (d && stats.domains.some((item) => item.domain === d)) setDomain(d);
    if (t === "x86_64" || t === "arm64" || t === "wasm32" || t === "wasm64") {
      setTarget(t);
    }
    if (e && EFFECTS.includes(e)) setEffect(e);
    setUrlInitialized(true);
  }, []);

  useEffect(() => {
    let active = true;
    fetch("/api/catalog/index.json")
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<CompactRoutineTuple[]>;
      })
      .then((tuples) => {
        if (!active) return;
        setRoutines(tuples.map((tuple) => indexRoutine(unpackRoutine(tuple))));
        setFullLoaded(true);
      })
      .catch(() => {
        if (!active) return;
        setLoadError(true);
      });

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!urlInitialized) return;
    const params = new URLSearchParams();
    if (query.trim()) params.set("q", query.trim());
    if (domain) params.set("domain", domain);
    if (target) params.set("target", target);
    if (effect) params.set("effect", effect);
    const qs = params.toString();
    const nextUrl = qs
      ? `${window.location.pathname}?${qs}`
      : window.location.pathname;
    window.history.replaceState(null, "", nextUrl);
  }, [query, domain, target, effect, urlInitialized]);

  const hasFilters = Boolean(query.trim() || domain || target || effect);

  const filtered = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    const terms = trimmed ? trimmed.split(/\s+/).filter(Boolean) : [];
    const results: Array<{ item: IndexedRoutine; score: number }> = [];

    for (let i = 0; i < routines.length; i++) {
      const item = routines[i];
      if (domain && item.routine.domain !== domain) continue;
      const candidateArches = target
        ? item.routine.arches.filter((a) => a.arch === target)
        : item.routine.arches;
      if (candidateArches.length === 0) continue;
      if (
        effect &&
        !candidateArches.some((a) => matchesEffect(a.sideEffect, effect))
      ) {
        continue;
      }

      if (terms.length > 0) {
        const score = scoreRoutine(item, terms);
        if (score < 0) continue;
        results.push({ item, score });
      } else {
        results.push({ item, score: 0 });
      }
    }

    if (terms.length > 0) {
      results.sort(
        (a, b) =>
          b.score - a.score ||
          a.item.routine.id.localeCompare(b.item.routine.id),
      );
    }

    return results.map((entry) => entry.item.routine);
  }, [routines, query, domain, target, effect]);

  const visible = filtered.slice(0, visibleCount);
  const isLoadingFiltered = !fullLoaded && !loadError && hasFilters;
  const totalDisplayedCount =
    !fullLoaded && !hasFilters ? stats.totalRoutines : filtered.length;

  function resetFilters() {
    setQuery("");
    setDomain("");
    setTarget("");
    setEffect("");
    restart();
  }

  function restart() {
    setVisibleCount(PAGE_SIZE);
    const bottom = header.current?.getBoundingClientRect().bottom;
    if (bottom !== undefined && bottom < 64) window.scrollBy(0, bottom - 64);
  }

  return (
    <div className={c.page}>
      <header ref={header} className={c.header}>
        <div>
          <h1>Routine catalog</h1>
          <p>
            {stats.totalRoutines.toLocaleString("en-US")} verified routines
            across {stats.totalDomains} domains.
          </p>
        </div>
        <Link href={docsCatalogHref}>Catalog guide →</Link>
      </header>
      <div className={c.toolbar}>
        <div className={c.search}>
          <svg
            width="18"
            height="18"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            aria-hidden="true"
          >
            <circle cx="7" cy="7" r="4.75" />
            <path d="M10.5 10.5 14 14" strokeLinecap="round" />
          </svg>
          <input
            ref={search}
            type="search"
            aria-label="Search catalog routines"
            aria-keyshortcuts="/"
            placeholder="Search routines or registers"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              restart();
            }}
          />
          {!query && <kbd>/</kbd>}
        </div>
        <div className={c.select}>
          <select
            aria-label="Filter by domain"
            value={domain}
            onChange={(e) => {
              setDomain(e.target.value);
              restart();
            }}
          >
            <option value="">All domains</option>
            {stats.domains.map((item) => (
              <option key={item.domain} value={item.domain}>
                {item.domain} ({item.count})
              </option>
            ))}
          </select>
          <SelectChevron />
        </div>
        <div className={c.select}>
          <select
            aria-label="Filter by target"
            value={target}
            onChange={(e) => {
              setTarget(e.target.value as CatalogArchKey | "");
              restart();
            }}
          >
            <option value="">All targets</option>
            {CATALOG_ARCH_ORDER.map((key) => (
              <option key={key} value={key}>
                {CATALOG_ARCH_LABELS[key]}
              </option>
            ))}
          </select>
          <SelectChevron />
        </div>
        <div className={c.select}>
          <select
            aria-label="Filter by memory effect"
            value={effect}
            onChange={(e) => {
              setEffect(e.target.value);
              restart();
            }}
          >
            <option value="">All effects</option>
            {EFFECTS.map((key) => (
              <option key={key} value={key}>
                {formatSideEffect(key)}
              </option>
            ))}
          </select>
          <SelectChevron />
        </div>
      </div>
      <div className={`${c.row} ${c.labels}`}>
        <div aria-live="polite" className={c.countCell}>
          {isLoadingFiltered ? (
            <span
              className={`${c.skeleton} ${c.skelCount}`}
              aria-hidden="true"
            />
          ) : (
            <span>
              {totalDisplayedCount.toLocaleString("en-US")}{" "}
              {totalDisplayedCount === 1 ? "routine" : "routines"}
            </span>
          )}
          {hasFilters && <button onClick={resetFilters}>Clear filters</button>}
        </div>
        <span>Side effects</span>
        <span>Targets</span>
        <span>Code size</span>
      </div>
      {loadError && (
        <p role="alert" className={c.error}>
          Could not load the full catalog. Reload to retry.
        </p>
      )}
      <div ref={results} className={c.list} aria-busy={isLoadingFiltered}>
        {isLoadingFiltered ? (
          <CatalogRowsSkeleton count={8} />
        ) : (
          visible.map((r) => {
            const arches = r.arches.filter(
              (a) =>
                (!target || a.arch === target) &&
                matchesEffect(a.sideEffect, effect),
            );
            const path = routinePath(r, stats.archived);
            const term = query.trim().toLowerCase();
            const match = term ? r.name.toLowerCase().indexOf(term) : -1;
            const selected = target || effect ? `?target=${arches[0].arch}` : "";
            return (
              <Link
                className={c.row}
                href={`${catalogHref}/${path}${selected}`}
                prefetch={false}
                key={path}
              >
                <div>
                  <div className={c.identifier}>
                    <span>{r.domain}/</span>
                    {match < 0 ? (
                      r.name
                    ) : (
                      <>
                        {r.name.slice(0, match)}
                        <mark>{r.name.slice(match, match + term.length)}</mark>
                        {r.name.slice(match + term.length)}
                      </>
                    )}
                    {path !== r.id && `@${r.version}`}
                  </div>
                  <p>{r.summary}</p>
                </div>
                <span>
                  {[
                    ...new Set(arches.map((a) => formatSideEffect(a.sideEffect))),
                  ].join(", ")}
                </span>
                <span>
                  {arches.map((a) => CATALOG_ARCH_LABELS[a.arch]).join(" · ")}
                </span>
                <span>{formatByteRange(arches)}</span>
              </Link>
            );
          })
        )}
      </div>
      {fullLoaded && !filtered.length && (
        <div className={c.empty}>
          <h2>No matching routines</h2>
          <p>Try a shorter name or remove a filter.</p>
          <button onClick={resetFilters}>Show all routines</button>
        </div>
      )}
      {!isLoadingFiltered && visibleCount < filtered.length && (
        <button
          className={c.more}
          onClick={() => setVisibleCount((n) => n + PAGE_SIZE)}
        >
          Show {Math.min(PAGE_SIZE, filtered.length - visibleCount)} more
        </button>
      )}
    </div>
  );
}
