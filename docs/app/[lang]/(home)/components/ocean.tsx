"use client";

import { useEffect, useRef, useState } from "react";
import still from "./ocean-wasm.webp";
import s from "../home.module.css";

export function Ocean() {
  const ref = useRef<HTMLCanvasElement>(null);
  const toggle = useRef<() => void>(() => {});
  const [playing, setPlaying] = useState(false);
  const [failed, setFailed] = useState(false);
  const [drawn, setDrawn] = useState(false);

  useEffect(() => {
    const canvas = ref.current;
    if (
      !canvas ||
      !canvas.transferControlToOffscreen ||
      !("gpu" in navigator) ||
      !navigator.gpu
    ) {
      setFailed(true);
      return;
    }
    const motion = matchMedia("(prefers-reduced-motion: reduce)");
    const phone = matchMedia("(max-width: 639px)");
    const controller = new AbortController();
    const { signal } = controller;
    let worker: Worker | undefined;
    let firstFrame = true;
    let visible = false;
    let paused = motion.matches;
    let frame = 0;
    let busy = false;
    let time = 0;
    let previous = 0;

    function stop() {
      cancelAnimationFrame(frame);
      controller.abort();
      worker?.terminate();
    }
    function fail() {
      if (signal.aborted) return;
      stop();
      setDrawn(false);
      setFailed(true);
    }
    async function start(target: HTMLCanvasElement) {
      try {
        const [program, shader] = await Promise.all([
          fetch("/api/ocean/ocean.wasm", { signal }),
          fetch("/api/ocean/ocean.wgsl", { signal }),
        ]);
        if (!program.ok || !shader.ok) return fail();
        const wasm = await program.arrayBuffer();
        const code = await shader.text();
        if (signal.aborted) return;
        worker = new Worker("/ocean-worker.js");
        worker.onerror = fail;
        worker.onmessage = ({ data }) => {
          if (signal.aborted) return;
          if (data === "failed") return fail();
          if (data === "drawn" && firstFrame && !paused) {
            firstFrame = false;
            setDrawn(true);
          }
          busy = false;
          schedule();
        };
        const offscreen = target.transferControlToOffscreen();
        worker.postMessage({ canvas: offscreen, wasm, shader: code }, [
          offscreen,
          wasm,
        ]);
      } catch {
        fail();
      }
    }
    function active() {
      return !signal.aborted && !paused && visible && !document.hidden;
    }
    function schedule() {
      cancelAnimationFrame(frame);
      if (active() && !busy) frame = requestAnimationFrame(tick);
    }
    function tick(now: number) {
      if (!active()) return;
      if (!worker) {
        // One more animation frame ensures the server-rendered still paints first.
        frame = requestAnimationFrame(() => {
          if (!active() || !canvas) return;
          busy = true;
          void start(canvas);
        });
        return;
      }
      const elapsed = previous ? now - previous : 0;
      if (previous && elapsed < 1000 / (phone.matches ? 20 : 30) - 0.5) {
        schedule();
        return;
      }
      previous = now;
      time = (time + elapsed) % 10000;
      // One frame in flight: slow devices never accumulate queued GPU work.
      busy = true;
      worker.postMessage({ width: phone.matches ? 512 : 800, time });
    }
    function sync() {
      if (!active()) previous = 0;
      setPlaying(active());
      schedule();
    }
    toggle.current = () => {
      paused = !paused;
      sync();
    };
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    });
    observer.observe(canvas);
    motion.addEventListener(
      "change",
      () => {
        paused = motion.matches;
        if (paused) {
          firstFrame = true;
          setDrawn(false);
        }
        sync();
      },
      { signal },
    );
    document.addEventListener("visibilitychange", sync, { signal });
    return () => {
      observer.disconnect();
      stop();
    };
  }, []);

  return (
    <figure className={s.output}>
      <div className={s.scene}>
        <img
          src={still.src}
          width={still.width}
          height={still.height}
          fetchPriority="high"
          alt="Sunlight on the waves in the 10-second ocean-wasm loop"
        />
        <canvas
          ref={ref}
          aria-hidden="true"
          style={{ opacity: drawn ? 1 : 0 }}
        />
      </div>
      <figcaption>
        <a href="https://github.com/vercel-labs/zerolang/tree/main/examples/ocean-wasm">
          ocean-wasm ↗
        </a>
        {!failed && (
          <button
            type="button"
            aria-label={playing ? "Pause ocean" : "Play ocean"}
            onClick={() => toggle.current()}
          >
            <svg
              aria-hidden="true"
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="currentColor"
            >
              <path
                d={playing ? "M3 2h3v12H3zM10 2h3v12h-3z" : "M4 2v12l10-6z"}
              />
            </svg>
          </button>
        )}
      </figcaption>
    </figure>
  );
}
