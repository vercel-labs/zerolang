"use client";

import { useState } from "react";
import ocean from "./ocean-wasm.webp";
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

function InstallCommand() {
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

function Arrow() {
  return <span className={s.arrow} aria-hidden="true" />;
}

export function Hero({ children }: { children: React.ReactNode }) {
  const [index, setIndex] = useState(0);
  const [lang, name, intent] = languages[index];
  const next = (index + 1) % languages.length;

  return (
    <section className={s.section}>
      <div className={s.intro}>
        <div className={s.title}>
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
            , <br />
            and let agents write the machine code.
          </h1>
          <p>
            No compiler, no build step. Agents write the machine code directly,
            and zerolang checks it before it runs.
          </p>
        </div>
        {children}
        <InstallCommand />
      </div>
      <figure
        className={s.diagram}
        aria-label="From the design of ocean-wasm to the running app"
      >
        <div className={s.design}>
          <h2>You shape the design</h2>
          <div className={s.intent}>
            <div className={s.file}>
              <code>intent.md</code>
              <svg
                className={s.note}
                aria-hidden="true"
                viewBox="0 0 330 88"
                width="165"
                height="44"
              >
                <path d="M85 32C80 50 82 64 103 32 105 24 103 30 103 35 101 59 92 80 82 74 72 69 93 59 110 49M122 31C115 29 106 43 110 49 115 59 131 43 124 33 123 30 118 33 120 36 121 40 128 39 132 37M136 29C129 49 131 65 149 34 154 25 151 29 150 34 148 43 146 53 153 47M160 30C161 32 156 45 157 49 158 43 168 26 174 30M193 25C189 58 195 52 205 31 208 26 209 28 207 32 205 61 220 40 221 25 219 29 220 33 227 31M244 21C235 19 224 36 227 43 233 53 252 35 245 24 244 22 239 24 240 28 240 33 248 30 253 28M255 23C255 25 253 38 252 43 255 35 263 19 270 23M287 21C281 7 265 36 272 41 278 45 289 24 290 16 292 4 295-5 292-2 292 0 284 39 289 39 289 40 291 38 291 37M310 20C311 9 291 19 299 26 304 29 315 33 303 38 297 41 293 39 293 38M68 40C45 30 18 39 6 60M28 47C18 52 13 58 6 60 7 54 9 42 7 37" />
              </svg>
            </div>
            <p aria-live="polite" lang={lang}>
              {intent}
            </p>
          </div>
        </div>
        <Arrow />
        <div className={s.bytes}>
          <span>agents write machine code</span>
          {/* ocean.hex, step_frame at 0x1524 */}
          <code>
            20 02 41 90 ce 00 6f 22
            <br />
            04 41 00 48 04 40 20 04
            <br />
            41 90 ce 00 6a 21 04 0b
          </code>
        </div>
        <Arrow />
        <div className={s.check}>
          <span>
            <svg
              aria-hidden="true"
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M2 8l4 4 8-8" />
            </svg>
            checked by <span>zerolang</span>
          </span>
          <small>review + audit agents</small>
        </div>
        <Arrow />
        <div className={s.result}>
          <h2>
            You judge the experience
            <svg
              className={s.note}
              aria-hidden="true"
              viewBox="0 0 240 92"
              width="120"
              height="46"
            >
              <path d="M53 24C58 21 62 16 63 15 61 24 58 42 57 48M86 15C76 15 65 45 75 46 85 51 102 11 84 15M109 29C110 19 92 29 100 35 105 38 114 41 103 46 98 48 94 47 93 46M133 36C147 17 147-7 140 6 135 14 126 59 141 41M158 25C149 22 139 36 144 42 149 51 166 37 160 27 158 24 152 26 154 30 156 34 164 33 167 31M186 23C177 18 166 34 169 41 175 53 193 38 187 25 185 21 181 24 181 28 182 33 190 32 194 30M195 20C196 29 191 53 191 61 193 42 198 23 207 21 219 19 208 44 197 41M34 34C15 43 3 66 8 86M14 64C11 73 11 81 8 86 5 82-1 73-6 71" />
            </svg>
          </h2>
          <img
            src={ocean.src}
            alt="Sunlight reflecting off the waves in the 10-second ocean-wasm loop"
            width="1080"
            height="675"
          />
        </div>
      </figure>
    </section>
  );
}
