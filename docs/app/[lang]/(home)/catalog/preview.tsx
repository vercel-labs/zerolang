"use client";

import { useState } from "react";
import Link from "next/link";
import {
  CATALOG_ARCH_LABELS,
  type CatalogArchContract,
  type RoutineDetail,
  type BuildDetail,
} from "@/lib/catalog-types";
import s from "../home.module.css";
import c from "./catalog.module.css";
import { CatalogSampleSkeleton } from "./skeletons";

export function TargetPicker({
  routine,
  current,
  select,
}: {
  routine: RoutineDetail;
  current: CatalogArchContract;
  select: (contract: CatalogArchContract) => void;
}) {
  return (
    <div className={c.targets} role="group" aria-label="Target architecture">
      {routine.arches.map((a) => (
        <button
          key={a.arch}
          aria-pressed={a.arch === current.arch}
          onClick={() => select(a)}
        >
          {CATALOG_ARCH_LABELS[a.arch]}
        </button>
      ))}
    </div>
  );
}

export function Bytes({ build, count }: { build: BuildDetail; count: number }) {
  return (
    <div className={c.bytes}>
      <div className={c.file}>
        <span>code.hex</span>
        <span>{count} bytes</span>
      </div>
      {build.preview.map((entry, idx) =>
        entry.length === 1 ? (
          <div key={`h-${idx}`} className={c.sectionHeader}>
            {entry[0]}
          </div>
        ) : (
          <div key={`${entry[0]}-${idx}`} className={c.instruction}>
            <span>{entry[0]}</span>
            <span>{entry[1]}</span>
          </div>
        ),
      )}
    </div>
  );
}

export function CatalogSample({
  routines,
  href,
  count,
}: {
  routines: RoutineDetail[];
  href: string;
  count: number;
}) {
  const [index, setIndex] = useState(0);
  const routine = routines[index];
  const [target, setTarget] = useState(routine?.arches[0]?.arch);
  if (!routine) return <CatalogSampleSkeleton />;
  const contract =
    routine.arches.find((a) => a.arch === target) ?? routine.arches[0];
  return (
    <section className={`${s.wrap} ${s.grid} ${s.catalog}`} id="catalog">
      <div className={s.catalogCopy}>
        <h2>Reuse verified machine code.</h2>
        <p>
          Pick a routine, check its contract, and place its bytes unchanged. At
          each call site, zerolang checks the arguments against the contract
          without analyzing the body again.
        </p>
        <div className={c.samples} role="group" aria-label="Sample routine">
          {routines.map((r, i) => (
            <button
              key={r.id}
              aria-pressed={index === i}
              onClick={() => setIndex(i)}
            >
              <span>
                {r.domain}
                <span>/{r.name}</span>
              </span>
              <span>
                {r.arches.find((a) => a.arch === contract.arch)?.bytes} B
              </span>
            </button>
          ))}
        </div>
        <Link className={s.textLink} href={href}>
          Browse all {count.toLocaleString("en-US")} routines →
        </Link>
      </div>
      <div className={s.catalogPanel}>
        <div className={c.sampleTop}>
          <strong>{routine.id}</strong>
          <TargetPicker
            routine={routine}
            current={contract}
            select={(a) => setTarget(a.arch)}
          />
        </div>
        <Bytes build={routine.builds[contract.arch]!} count={contract.bytes} />
        <div className={c.sampleBottom}>
          <span>
            {contract.sideEffect}
            {!contract.arch.startsWith("wasm") &&
              ` · ${contract.stackBytes} B stack`}
          </span>
          <Link href={`${href}/${routine.id}?target=${contract.arch}`}>
            View contract →
          </Link>
        </div>
      </div>
    </section>
  );
}
