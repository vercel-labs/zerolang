import type { ReactNode } from "react";
import files from "./file-sizes.json";
import times from "./verify-times.json";
import s from "./figures.module.css";
import { address, offset, sum } from "./leaf-sum";

const refusals = [
  [
    "31 c0 48 ff c0 eb fb",
    "the counter has no bounded value at its update, so a wrap cannot be ruled out",
  ],
  ["0f 05 c3", "syscall: raw system calls are not part of the leaf ABI"],
  ["0f b6 04 37 c3", "this read can pass the maximum input size"],
] as const;

export function VerifierFigure({ children }: { children: ReactNode }) {
  return (
    <div className={`${s.plate} ${s.proof}`}>
      <div className={s.list}>
        <svg viewBox="0 0 55 400" preserveAspectRatio="none" aria-hidden="true">
          <path d="M53 100H6V380H53l-6 -4m6 4 -6 4" stroke="var(--dim)" />
          <path
            d="M53 340H31V180H53l-6 -4m6 4 -6 4"
            stroke="var(--accent)"
            strokeWidth="2"
          />
        </svg>
        {sum.map(([hex, instruction, role], i) => (
          <div key={hex} className={s.instruction}>
            <code>{address(offset(i))}</code>
            <code>{hex}</code>
            <code>{instruction}</code>
            <span>{role}</span>
          </div>
        ))}
      </div>
      <div className={s.subtitle}>{children}</div>
      <div className={s.results}>
        <div className={s.verified}>
          <code>leaf_sum</code>
          <strong>
            {times.medianMs}
            <span> ms</span>
          </strong>
          Median of {times.runs} CLI runs
        </div>
        <div className={s.refusals}>
          {refusals.map(([hex, message], i) => (
            <div key={hex}>
              <code>{hex}</code>
              <span>{times.refusals[i]}</span>
              <p>{message}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// File order matches the captured Linux builds. The right square always fills
// the full frame. The left mark uses the exact same area per byte, without a minimum.
const builds = [
  [6, "Go static"],
  [7, "Go dynamic"],
  [5, "Rust static"],
  [4, "Rust dynamic"],
  [1, "clang -Os"],
  [2, "clang -Os static"],
  [3, "clang -O3 static"],
] as const;
export function SizeFigure() {
  return (
    <fieldset className={`${s.plate} ${s.scale}`}>
      <legend>Compare executable sizes by area</legend>
      {builds.map(([id, label], i) => {
        const file = files[id];
        const width = Math.sqrt(files[0].bytes / file.bytes) * 100;
        return (
          <div key={label} className={s.choice}>
            <input
              id={file.name}
              type="radio"
              name="compare"
              defaultChecked={!i}
            />
            <label htmlFor={file.name}>{label}</label>
            <div className={s.comparison}>
              <div className={s.original}>
                <div className={s.quantity}>
                  zerolang<strong>{files[0].bytes} B</strong>
                </div>
                <div className={s.speck} style={{ width: `${width}%` }} />
              </div>
              <div className={s.map}>
                <div className={s.quantity}>
                  {file.label}
                  <strong>{file.bytes.toLocaleString("en-US")} B</strong>
                </div>
              </div>
            </div>
          </div>
        );
      })}
    </fieldset>
  );
}

export function FaultFigure() {
  return (
    <div
      className={`${s.plate} ${s.memory}`}
      role="group"
      aria-label="An unverified read after abc landed on the first byte of the input guard page"
    >
      {["61", "62", "63"].map((value, i) => (
        <div className={s.byte} key={value}>
          <code>0x{(0x20001ffd + i).toString(16)}</code>
          <strong>{value}</strong>
          <span>{"abc"[i]}</span>
        </div>
      ))}
      <div className={s.guard}>
        <code>0x20002000</code>
        <svg
          viewBox="0 0 300 160"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          {Array.from({ length: 48 }, (_, i) => (
            <path
              key={i}
              d={`M${i * 10 - 160} 160l160 -160`}
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            />
          ))}
        </svg>
        <span>input-guard</span>
      </div>
      <div className={s.where}>
        <code>oob.hex:4</code>
        <code>movzx eax, byte [rdi+rsi]</code>
      </div>
      <div className={s.signal}>SIGSEGV</div>
    </div>
  );
}
