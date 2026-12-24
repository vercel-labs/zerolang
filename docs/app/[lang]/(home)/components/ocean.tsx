"use client";

import { useEffect, useRef, useState } from "react";
import still from "./ocean-wasm.webp";
import s from "../home.module.css";

// Captured from examples/ocean-wasm's renderAt() over one complete wave loop.
function play(video: HTMLVideoElement) {
  // Leave the poster in place when autoplay is blocked. Manual play must
  // call play() directly from the gesture, including on mobile Safari.
  if (!video.hasAttribute("src")) video.src = "/ocean-wasm.mp4";
  void video.play().catch(() => {});
}

export function Ocean() {
  const ref = useRef<HTMLVideoElement>(null);
  const [playing, setPlaying] = useState(false);
  const [failed, setFailed] = useState(false);
  const paused = useRef<boolean | null>(null);

  useEffect(() => {
    const video = ref.current;
    if (!video || failed) return;
    const motion = matchMedia("(prefers-reduced-motion: reduce)");
    let visible = false;
    const sync = () => {
      if (!visible || document.hidden || (paused.current ?? motion.matches)) {
        video.pause();
        return;
      }
      play(video);
    };
    function preferenceChanged() {
      paused.current = null;
      sync();
    }
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    });
    observer.observe(video);
    motion.addEventListener("change", preferenceChanged);
    document.addEventListener("visibilitychange", sync);
    return () => {
      observer.disconnect();
      motion.removeEventListener("change", preferenceChanged);
      document.removeEventListener("visibilitychange", sync);
      video.pause();
    };
  }, [failed]);

  return (
    <figure className={s.output}>
      <video
        ref={ref}
        aria-label="Sunlight on the waves in the 10-second ocean-wasm loop"
        poster={still.src}
        preload="none"
        muted
        loop
        playsInline
        onPlaying={() => setPlaying(true)}
        onPause={() => setPlaying(false)}
        onError={() => setFailed(true)}
      />
      <figcaption>
        <a href="https://github.com/vercel-labs/zerolang/tree/main/examples/ocean-wasm">
          ocean-wasm ↗
        </a>
        {!failed && (
          <button
            type="button"
            aria-label={playing ? "Pause ocean" : "Play ocean"}
            onClick={() => {
              const video = ref.current;
              if (!video) return;
              paused.current = !video.paused;
              if (video.paused) play(video);
              else video.pause();
            }}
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
