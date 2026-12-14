import { createGeistdocs } from "@vercel/geistdocs/next";
import type { NextConfig } from "next";

const withGeistdocs = createGeistdocs();

// The site's top-level pages moved under /docs when it adopted Geistdocs. Keep
// the shorter URLs working for anything that already links to them.
const legacySlugs = [
  "install",
  "getting-started",
  "cli",
  "program-format",
  "catalog",
  "examples",
];

const config: NextConfig = {
  // The generated AGENTS.md and CLAUDE.md describe the docs app to coding
  // agents. This repository keeps contributor instructions in its own AGENTS.md,
  // so the docs app does not write new ones into the tree.
  agentRules: false,
  cacheComponents: true,
  partialPrefetching: true,
  // The social cards read their fonts and logo from app/[lang]/og at runtime.
  outputFileTracingIncludes: {
    "/[lang]/og": ["./app/[lang]/og/*.ttf", "./app/[lang]/og/labs-logo.svg"],
    "/[lang]/og/[...slug]": [
      "./app/[lang]/og/*.ttf",
      "./app/[lang]/og/labs-logo.svg",
    ],
  },
  async redirects() {
    return [
      ...legacySlugs.map((slug) => ({
        source: `/${slug}`,
        destination: `/docs/${slug}`,
        permanent: true,
      })),
      // The measurements page was removed with the speed comparisons it carried.
      { source: "/docs/measurements", destination: "/docs", permanent: false },
    ];
  },
};

export default withGeistdocs(config);
