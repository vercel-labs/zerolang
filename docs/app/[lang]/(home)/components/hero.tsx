"use client";

import { useState } from "react";
import { IntentFile } from "./annotations";
import { Ocean } from "./ocean";
import s from "../home.module.css";

const languages = [
  [
    "en",
    "English",
    "Simulate the open ocean. Make the waves loop every 10 seconds with no visible jump.",
  ],
  [
    "es",
    "Español",
    "Simula el mar abierto. Haz que las olas se repitan cada 10 segundos sin saltos visibles.",
  ],
  [
    "ja",
    "日本語",
    "外洋の波をシミュレートしてください。つなぎ目が見えないように、10秒ごとに繰り返します。",
  ],
  [
    "de",
    "Deutsch",
    "Simuliere das offene Meer. Die Wellen sollen sich alle 10 Sekunden ohne sichtbaren Sprung wiederholen.",
  ],
  [
    "fr",
    "Français",
    "Simule la haute mer. Fais en sorte que les vagues se répètent toutes les 10 secondes sans coupure visible.",
  ],
  [
    "hi",
    "हिन्दी",
    "खुले समुद्र का दृश्य बनाओ। लहरें हर 10 सेकंड में इस तरह दोहराएँ कि कोई झटका न दिखे।",
  ],
  [
    "zh",
    "中文",
    "模拟开阔的海面。让海浪每 10 秒循环一次，画面衔接自然，看不出跳动。",
  ],
];

const command = "curl -fsSL https://zerolang.ai/install.sh | sh";

export function InstallCommand() {
  const [status, setStatus] = useState("");

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setStatus("Copied");
    } catch {
      setStatus("Select and copy the command manually.");
    }
  }

  return (
    <div className={s.install}>
      <div className={s.snippet}>
        <code tabIndex={0} aria-label="Install zerolang">
          {command}
        </code>
        <button
          type="button"
          aria-label="Copy install command"
          title="Copy install command"
          onClick={copy}
          onBlur={() => setStatus("")}
        >
          <svg
            width="16"
            height="16"
            viewBox="0 0 16 16"
            aria-hidden="true"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          >
            {status === "Copied" ? (
              <path d="M2 8l4 4 8-8" />
            ) : (
              <>
                <rect x="5.5" y="5.5" width="9" height="9" rx="1.5" />
                <path d="M10.5 3V2.5a1 1 0 0 0-1-1h-7a1 1 0 0 0-1 1v7a1 1 0 0 0 1 1H3" />
              </>
            )}
          </svg>
        </button>
      </div>
      <span
        role="status"
        className={status === "Copied" ? "sr-only" : undefined}
      >
        {status}
      </span>
    </div>
  );
}

export function Hero() {
  const [index, setIndex] = useState(0);
  const [lang, name, intent] = languages[index];
  const next = (index + 1) % languages.length;

  return (
    <section className={s.opening}>
      <div className={s.wrap}>
        <div className={s.lead}>
          <h1>
            Write the intent in plain{" "}
            <button
              type="button"
              aria-label={`${name}. Switch to ${languages[next][1]}`}
              onClick={() => setIndex(next)}
            >
              <span lang={lang}>{name}</span>
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M3 8h17l-4-4M21 16H4l4 4" />
              </svg>
            </button>
            , and let agents write the machine code.
          </h1>
          <p>
            zerolang checks and runs the exact bytes your agent writes. No
            compiler, no build time.
          </p>
          <InstallCommand />
        </div>
        <div className={s.example}>
          <IntentFile annotated />
          <blockquote lang={lang} aria-live="polite">
            {intent}
          </blockquote>
        </div>
      </div>
      <Ocean />
    </section>
  );
}
