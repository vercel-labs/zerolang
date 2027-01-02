"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import {
  CATALOG_ARCH_LABELS,
  CATALOG_ARCH_ORDER,
  type CatalogArchKey,
  type CatalogRoutine,
  type CatalogStats,
  type CompactRoutineTuple,
  formatByteRange,
  formatSideEffect,
  formatSignature,
  formatTermination,
  unpackRoutine,
} from "@/lib/catalog-types";
import c from "./catalog.module.css";

interface IndexedRoutine {
  routine: CatalogRoutine;
  idLower: string;
  nameLower: string;
  domainLower: string;
  searchText: string;
}

const PAGE_SIZE = 50;

function indexRoutine(routine: CatalogRoutine): IndexedRoutine {
  const parts: string[] = [
    routine.id,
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
    } else if (item.idLower.startsWith(term) || item.nameLower.startsWith(term)) {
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
}

export function CatalogBrowser({
  stats,
  initialRoutines,
  docsCatalogHref,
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
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [urlInitialized, setUrlInitialized] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("q") ?? "";
    const d = params.get("domain") ?? "";
    const t = params.get("target") ?? "";
    const e = params.get("effect") ?? "";
    if (q) setQuery(q);
    if (d) setDomain(d);
    if (
      t === "x86_64" ||
      t === "arm64" ||
      t === "wasm32" ||
      t === "wasm64"
    ) {
      setTarget(t);
    }
    if (e) setEffect(e);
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
  const totalDisplayedCount =
    !fullLoaded && !hasFilters ? stats.totalRoutines : filtered.length;

  function resetFilters() {
    setQuery("");
    setDomain("");
    setTarget("");
    setEffect("");
    setVisibleCount(PAGE_SIZE);
  }

  function selectDomain(nextDomain: string) {
    setDomain(nextDomain);
    setVisibleCount(PAGE_SIZE);
  }

  function selectTarget(nextTarget: CatalogArchKey | "") {
    setTarget(nextTarget);
    setVisibleCount(PAGE_SIZE);
  }

  function toggleExpanded(key: string) {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function copyCommand(key: string, command: string) {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedId(key);
      window.setTimeout(() => {
        setCopiedId((current) => (current === key ? null : current));
      }, 1500);
    } catch {
      setCopiedId(null);
    }
  }

  return (
    <>
      <header className={c.header}>
        <div className={c.headerInner}>
          <div className={c.headerCopy}>
            <h1>Verified routine catalog.</h1>
            <p>
              Search machine code routines sealed by SHA-256 digests and checked
              against their ABI, memory, and termination contracts. An agent
              places a matching routine unchanged with{" "}
              <code>zero catalog place</code>.
            </p>
            <div className={c.headerLinks}>
              <Link href={docsCatalogHref}>Catalog format and CLI docs →</Link>
              <a href="https://github.com/vercel-labs/zerolang/tree/main/catalog">
                Browse source on GitHub ↗
              </a>
            </div>
          </div>
          <div className={c.metrics} aria-label="Catalog totals">
            <div className={c.metric}>
              <span className={c.metricValue}>
                {stats.totalRoutines.toLocaleString("en-US")}
              </span>
              <span className={c.metricLabel}>Routines</span>
            </div>
            <div className={c.metric}>
              <span className={c.metricValue}>
                {stats.totalDomains.toLocaleString("en-US")}
              </span>
              <span className={c.metricLabel}>Domains</span>
            </div>
            <div className={c.metric}>
              <span className={c.metricValue}>
                {stats.totalBuilds.toLocaleString("en-US")}
              </span>
              <span className={c.metricLabel}>Target builds</span>
            </div>
          </div>
        </div>
      </header>

      <section className={c.browser} aria-label="Routine search and list">
        <div className={c.controls} role="search">
          <div className={c.searchField}>
            <svg
              className={c.searchIcon}
              width="16"
              height="16"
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
              type="search"
              className={c.searchInput}
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setVisibleCount(PAGE_SIZE);
              }}
              placeholder="Search routines, domains, or targets..."
              aria-label="Search catalog routines"
            />
            {query ? (
              <button
                type="button"
                className={c.clearBtn}
                onClick={() => {
                  setQuery("");
                  setVisibleCount(PAGE_SIZE);
                }}
                aria-label="Clear search"
              >
                ×
              </button>
            ) : null}
          </div>

          <select
            className={c.select}
            value={domain}
            onChange={(event) => selectDomain(event.target.value)}
            aria-label="Filter by domain"
          >
            <option value="">
              All domains ({stats.totalDomains})
            </option>
            {stats.domains.map((item) => (
              <option key={item.domain} value={item.domain}>
                {item.domain} ({item.count})
              </option>
            ))}
          </select>

          <select
            className={c.select}
            value={effect}
            onChange={(event) => {
              setEffect(event.target.value);
              setVisibleCount(PAGE_SIZE);
            }}
            aria-label="Filter by memory effect"
          >
            <option value="">All memory classes</option>
            <option value="pure">pure</option>
            <option value="mem_write">mem_write</option>
            <option value="stateful_arena">stateful_arena</option>
            <option value="syscall">syscall</option>
          </select>
        </div>

        <div className={c.filterRow}>
          <div className={c.targetGroup} role="group" aria-label="Filter by target">
            <button
              type="button"
              className={`${c.pill} ${target === "" ? c.pillActive : ""}`}
              onClick={() => selectTarget("")}
            >
              All targets
            </button>
            {CATALOG_ARCH_ORDER.map((archKey) => (
              <button
                key={archKey}
                type="button"
                className={`${c.pill} ${target === archKey ? c.pillActive : ""}`}
                onClick={() => selectTarget(archKey)}
              >
                {CATALOG_ARCH_LABELS[archKey]}
                <span className={c.pillCount}>
                  {stats.archCounts[archKey].toLocaleString("en-US")}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div className={c.domainStrip} aria-label="Popular domains">
          <span className={c.domainLabel}>Top domains</span>
          <button
            type="button"
            className={`${c.pill} ${domain === "" ? c.pillActive : ""}`}
            onClick={() => selectDomain("")}
          >
            All
          </button>
          {stats.topDomains.map((item) => (
            <button
              key={item.domain}
              type="button"
              className={`${c.pill} ${domain === item.domain ? c.pillActive : ""}`}
              onClick={() => selectDomain(item.domain)}
            >
              {item.domain}
              <span className={c.pillCount}>{item.count}</span>
            </button>
          ))}
        </div>

        <div className={c.statusBar} aria-live="polite">
          <span>
            {loadError ? (
              "Could not load the full catalog index. Showing the initial set."
            ) : !fullLoaded && hasFilters ? (
              "Loading full catalog index..."
            ) : (
              <>
                Showing{" "}
                <strong>{visible.length.toLocaleString("en-US")}</strong> of{" "}
                <strong>{totalDisplayedCount.toLocaleString("en-US")}</strong>{" "}
                {totalDisplayedCount === 1 ? "routine" : "routines"}
                {query.trim() ? ` for "${query.trim()}"` : ""}
                {domain ? ` in ${domain}` : ""}
                {target ? ` on ${CATALOG_ARCH_LABELS[target]}` : ""}
              </>
            )}
          </span>
          {hasFilters ? (
            <button
              type="button"
              className={c.resetBtn}
              onClick={resetFilters}
            >
              Reset filters
            </button>
          ) : null}
        </div>

        {visible.length === 0 ? (
          <div className={c.empty}>
            <h2>No matching routines</h2>
            <p>
              Try a broader query or clear the domain, target, or memory class
              filter.
            </p>
          </div>
        ) : (
          <div className={c.list}>
            {visible.map((routine) => {
              const rowKey = `${routine.id}@${routine.version}`;
              const isOpen = Boolean(expanded[rowKey]);
              const candidateArches = target
                ? routine.arches.filter((a) => a.arch === target)
                : routine.arches;
              const primaryArch =
                (effect
                  ? candidateArches.find((a) =>
                      matchesEffect(a.sideEffect, effect),
                    )
                  : undefined) ??
                candidateArches[0] ??
                routine.arches[0];
              const showCmd = primaryArch?.target
                ? `zero catalog show --id ${rowKey} --target ${primaryArch.target}`
                : `zero catalog show --id ${rowKey}`;
              const githubUrl = `https://github.com/vercel-labs/zerolang/tree/main/catalog/${routine.domain}/${routine.name}@${routine.version}`;

              return (
                <article key={rowKey} className={c.row}>
                  <div className={c.rowMain}>
                    <div className={c.rowTop}>
                      <span className={c.routineId}>{routine.id}</span>
                      <span className={c.version}>@{routine.version}</span>
                      <button
                        type="button"
                        className={c.domainTag}
                        onClick={() => selectDomain(routine.domain)}
                        title={`Filter by domain ${routine.domain}`}
                      >
                        {routine.domain}
                      </button>
                      <div className={c.archList}>
                        {routine.arches.map((a) => (
                          <span key={a.arch} className={c.archBadge}>
                            {CATALOG_ARCH_LABELS[a.arch]}
                          </span>
                        ))}
                        <button
                          type="button"
                          className={c.expandBtn}
                          aria-expanded={isOpen}
                          onClick={() => toggleExpanded(rowKey)}
                        >
                          {isOpen ? "Hide contract" : "Contract"}
                        </button>
                      </div>
                    </div>

                    <p className={c.summary}>{routine.summary}</p>

                    <div className={c.contractBar}>
                      <code className={c.signature}>
                        {formatSignature(primaryArch)}
                      </code>
                      {primaryArch ? (
                        <div className={c.metaChips}>
                          <span className={c.metaChip}>
                            {formatSideEffect(primaryArch.sideEffect)}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className={c.metaChip}>
                            {formatTermination(primaryArch.termination)}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className={c.metaChip}>
                            {formatByteRange(routine.arches)}
                          </span>
                        </div>
                      ) : null}
                    </div>
                  </div>

                  {isOpen ? (
                    <div className={c.drawer}>
                      <div className={c.archGrid}>
                        {routine.arches.map((a) => (
                          <div key={a.arch} className={c.archCard}>
                            <div className={c.archCardHead}>
                              <strong>{a.target}</strong>
                              <span>{a.bytes} B</span>
                            </div>
                            <dl className={c.contractList}>
                              <dt>Profile</dt>
                              <dd>{a.profile}</dd>
                              <dt>Memory</dt>
                              <dd>{a.sideEffect}</dd>
                              <dt>Termination</dt>
                              <dd>{formatTermination(a.termination)}</dd>
                              <dt>Stack</dt>
                              <dd>{a.stackBytes} B</dd>
                              <dt>Verified</dt>
                              <dd>{a.verificationMode}</dd>
                              <dt>Params</dt>
                              <dd>
                                <div className={c.bindingList}>
                                  {a.params.length > 0 ? (
                                    a.params.map((p, idx) => (
                                      <span key={`${p.slot}-${idx}`}>
                                        {p.slot}: {p.name} ({p.kind}
                                        {p.access ? ` ${p.access}` : ""})
                                      </span>
                                    ))
                                  ) : (
                                    <span>none</span>
                                  )}
                                </div>
                              </dd>
                              <dt>Returns</dt>
                              <dd>
                                <div className={c.bindingList}>
                                  {a.returns.length > 0 ? (
                                    a.returns.map((r, idx) => (
                                      <span key={`${r.slot}-${idx}`}>
                                        {r.slot}: {r.name} ({r.kind})
                                      </span>
                                    ))
                                  ) : (
                                    <span>void</span>
                                  )}
                                </div>
                              </dd>
                            </dl>
                          </div>
                        ))}
                      </div>

                      <div className={c.drawerFooter}>
                        <div className={c.cliBox}>
                          <code>{showCmd}</code>
                          <button
                            type="button"
                            className={c.copyBtn}
                            onClick={() => copyCommand(rowKey, showCmd)}
                          >
                            {copiedId === rowKey ? "Copied" : "Copy"}
                          </button>
                        </div>
                        <a className={c.sourceLink} href={githubUrl}>
                          Inspect bundle on GitHub ↗
                        </a>
                      </div>
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}

        {visible.length < filtered.length ? (
          <div className={c.loadMoreWrap}>
            <button
              type="button"
              className={c.loadMore}
              onClick={() => setVisibleCount((count) => count + PAGE_SIZE)}
            >
              Show{" "}
              {Math.min(PAGE_SIZE, filtered.length - visible.length)} more (
              {(filtered.length - visible.length).toLocaleString("en-US")}{" "}
              remaining)
            </button>
          </div>
        ) : null}
      </section>
    </>
  );
}
