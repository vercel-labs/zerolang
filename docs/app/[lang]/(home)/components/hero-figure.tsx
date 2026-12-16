"use client";

import {
  type CSSProperties,
  type KeyboardEvent,
  useEffect,
  useState,
} from "react";
import { address, bytes, offset, sum } from "./leaf-sum";
import s from "./figures.module.css";

const load = 4;
// One row at every width. Below 740px the figure shows the bytes up to and
// including the load (0000..000c), and below 550px only 0005..000c, so the
// labels stay readable and the scan still ends on 0009 with 0f b6 0c 17 shown.
const mid = { start: 0, end: 13 };
const phone = { start: 5, end: 13 };
const instructionAt = sum.flatMap(([hex], i) => hex.split(" ").map(() => i));

function step(i: number, selected: number) {
  return {
    className: `${s.step} ${i === selected ? s.rest : ""} ${i === load ? s.final : ""}`,
    style: { "--i": i } as CSSProperties,
  };
}

type Controls = { selected: number; choose: (i: number) => void };

function target(index: number, { selected, choose }: Controls) {
  const i = instructionAt[index];
  return {
    ...step(i, selected),
    "data-byte": index,
    onPointerMove: (event: React.PointerEvent) => {
      if (event.pointerType !== "touch") choose(i);
    },
    onClick: () => choose(i),
  };
}

// Rows run from the back edge toward the viewer, most significant bit first.
function Relief({
  start,
  end,
  ...controls
}: Controls & { start: number; end: number }) {
  const part = bytes.slice(start, end);
  return (
    <svg viewBox={`0 0 ${42 * part.length + 140} 326`} aria-hidden="true">
      {Array.from({ length: 8 }, (_, row) =>
        part.map((byte, col) => (
          <g
            key={`${row}-${col}`}
            transform={`translate(${col * 42 + (7 - row) * 17 + 2} ${row * 27 + 65})`}
            {...target(start + col, controls)}
          >
            <path d="M0 24h39l15 -24h-39Z" fill="transparent" />
            {parseInt(byte, 16) & (128 >> row) ? (
              <g className={s.block}>
                <path d="M0 0h39l15 -24H15z" />
                <path d="M0 0h39v24H0z" fill="currentColor" />
                <path d="M39 0l15 -24v24L39 24z" className={s.side} />
              </g>
            ) : (
              <circle cx="27" cy="12" r="2" className={s.dot} />
            )}
          </g>
        )),
      )}
      {part.map((byte, col) => (
        <g key={col} {...target(start + col, controls)}>
          <rect
            x={col * 42 + 1}
            y="282"
            width="42"
            height="32"
            fill="transparent"
          />
          <text x={col * 42 + 22} y="305" textAnchor="middle">
            {byte}
          </text>
        </g>
      ))}
    </svg>
  );
}

export function HeroFigure() {
  const [manual, choose] = useState<number | null>(null);
  const [playing, setPlaying] = useState(load);
  const [scan, setScan] = useState(false);
  useEffect(() => {
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (reduced.matches) return;
    setScan(true);
    function stop() {
      setScan(false);
      setPlaying(load);
    }
    reduced.addEventListener("change", stop, { once: true });
    return () => reduced.removeEventListener("change", stop);
  }, []);
  const active = manual ?? playing;
  const selected = manual ?? load;
  const controls = { selected, choose };
  const [, instruction, role] = sum[active];

  function handleKey(event: KeyboardEvent<HTMLDivElement>) {
    const last = sum.length - 1;
    switch (event.key) {
      case "ArrowRight":
      case "ArrowUp":
        choose(Math.min(last, active + 1));
        break;
      case "ArrowLeft":
      case "ArrowDown":
        choose(Math.max(0, active - 1));
        break;
      case "Home":
        choose(0);
        break;
      case "End":
        choose(last);
        break;
      default:
        return;
    }
    event.preventDefault();
  }

  return (
    <div
      className={`${s.plate} ${s.hero} ${scan && manual === null ? s.auto : ""}`}
      role="slider"
      tabIndex={0}
      aria-label="leaf_sum instruction"
      aria-valuemin={1}
      aria-valuemax={sum.length}
      aria-valuenow={active + 1}
      aria-valuetext={`${address(offset(active))}: ${instruction}. ${role}`}
      onKeyDown={handleKey}
    >
      <div className={s.plane}>
        <div className={s.wide}>
          <Relief start={0} end={bytes.length} {...controls} />
        </div>
        <div className={s.mid}>
          <Relief start={mid.start} end={mid.end} {...controls} />
        </div>
        <div className={s.phone}>
          <Relief start={phone.start} end={phone.end} {...controls} />
        </div>
      </div>
      <div className={s.decode} aria-hidden="true">
        {sum.map(([hex, op, description], i) => (
          <div
            key={hex}
            {...step(i, selected)}
            onAnimationStart={() => {
              if (i <= load) setPlaying(i);
            }}
            onAnimationEnd={() => {
              if (i === load) {
                setScan(false);
                setPlaying(load);
              }
            }}
          >
            <code>{address(offset(i))}</code>
            <code>{op}</code>
            <span>{description}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
