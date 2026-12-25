"use client";

import { useState } from "react";

export function CopyIntent({ source }: { source: string }) {
  const [label, setLabel] = useState("Copy Markdown");
  return (
    <button
      type="button"
      aria-live="polite"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(source);
          setLabel("Copied");
        } catch {
          setLabel("Copy failed");
        }
      }}
      onBlur={() => setLabel("Copy Markdown")}
    >
      {label}
    </button>
  );
}
