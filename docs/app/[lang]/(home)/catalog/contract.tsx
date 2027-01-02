"use client";
import { useState, useEffect } from "react";
import {
  type RoutineDetail,
  formatTermination,
  formatSideEffect,
} from "@/lib/catalog-types";
import { Bytes, TargetPicker } from "./preview";
import c from "./catalog.module.css";

function Command({ value }: { value: string }) {
  const [label, setLabel] = useState("Copy");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setLabel("Copied");
    } catch {
      setLabel("Select to copy");
    }
    window.setTimeout(() => setLabel("Copy"), 1800);
  }
  return (
    <div className={c.command}>
      <code>{value}</code>
      <button onClick={copy} aria-live="polite">
        {label}
      </button>
    </div>
  );
}

export function Contract({
  routine,
  source,
}: {
  routine: RoutineDetail;
  source: string;
}) {
  const [a, setContract] = useState(routine.arches[0]);
  useEffect(() => {
    const target = new URLSearchParams(location.search).get("target");
    setContract(
      routine.arches.find((item) => item.arch === target) ?? routine.arches[0],
    );
  }, [routine]);
  const build = routine.builds[a.arch]!;
  const key = `${routine.id}@${routine.version}`;
  return (
    <>
      <div className={c.bar}>
        <TargetPicker
          routine={routine}
          current={a}
          select={(next) => {
            setContract(next);
            const url = new URL(location.href);
            url.searchParams.set("target", next.arch);
            history.replaceState(null, "", url);
          }}
        />
        <span>{a.target}</span>
      </div>
      <div className={c.columns}>
        <div>
          <div className={c.contractHead}>
            <h2>Contract</h2>
            <a href={`${source}/manifest.json`}>manifest.json ↗</a>
          </div>
          <dl className={c.facts}>
            {[
              { label: "Inputs", items: a.params },
              { label: "Returns", items: a.returns },
            ].map(({ label, items }) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>
                  {items.length
                    ? items.map((p, i) => (
                        <div className={c.param} key={i}>
                          <span>{p.slot}</span> {p.name}{" "}
                          <small>
                            {p.kind} {"access" in p ? String(p.access) : null}
                          </small>
                        </div>
                      ))
                    : "None"}
                </dd>
              </div>
            ))}
            {!a.arch.startsWith("wasm") && (
              <div>
                <dt>Stack</dt>
                <dd>{a.stackBytes} B</dd>
              </div>
            )}
            <div>
              <dt>Side effects</dt>
              <dd>{formatSideEffect(a.sideEffect)}</dd>
            </div>
            <div>
              <dt>Termination</dt>
              <dd>{formatTermination(a.termination)}</dd>
            </div>
          </dl>
          <h2>Verification</h2>
          <dl className={c.facts}>
            <div>
              <dt>Mode</dt>
              <dd>{a.verificationMode}</dd>
            </div>
            <div>
              <dt>Profile</dt>
              <dd>{a.profile}</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd className={c.digest}>
                {build.digest.replace(/^sha256:/, "")}
              </dd>
            </div>
          </dl>
        </div>
        <div className={c.panel}>
          <Bytes build={build} count={a.bytes} />
          <a href={`${source}/${a.arch}/code.hex`}>View all bytes ↗</a>
        </div>
      </div>
      <h2>Commands</h2>
      <Command
        key={a.target}
        value={`zero catalog show --id ${key} --target ${a.target}`}
      />
      <Command
        value={`zero catalog place --project ./app --id ${key} --range ${routine.name}`}
      />
      <p>
        Use your project directory and an empty range. The project sets the
        placement target.
      </p>
    </>
  );
}
