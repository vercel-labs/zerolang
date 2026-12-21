import type {
  GeistdocsAgentReadinessConfig,
  GeistdocsAIConfig,
  GeistdocsNavbarBrand,
} from "@vercel/geistdocs/config";

export const navbarBrand: GeistdocsNavbarBrand = "labs";

export const navbarActiveProduct: string = "zerolang";

export const Logo = () => (
  <span
    className="font-sans text-[24.4px] font-semibold leading-none tracking-[-0.05em] text-black dark:text-white"
    style={{ transform: "translateY(-0.5px)" }}
  >
    zerolang
  </span>
);

export const github = {
  branch: "main",
  editPath: "docs/content/docs/{path}",
  owner: "vercel-labs",
  repo: "zerolang",
};

export const nav = [
  {
    label: "Docs",
    href: "/docs",
  },
  {
    label: "Source",
    href: `https://github.com/${github.owner}/${github.repo}/`,
  },
];

export const suggestions = [
  "What is zerolang?",
  "What runs today?",
  "What does the verifier check?",
  "What routines are in the catalog?",
];

export const title = "zerolang";

export const prompt =
  "You are a helpful assistant answering questions about zerolang, a research project from Vercel Labs in which agents write x86-64, AArch64, or WebAssembly machine code directly as hex bytes and a verifier checks every edit, with no compiler or assembler. It is an experiment: say what runs today and what does not, and quote only the measurements the documentation states.";

export const ai = {
  footer: (
    <div className="text-right">
      <a href="https://github.com/vercel-labs/zerolang">zerolang on GitHub</a>
    </div>
  ),
} satisfies GeistdocsAIConfig;

export const agent = {
  product: {
    name: "zerolang",
    description:
      "The toolchain for agent-written machine code. Programs are x86-64, AArch64, or WebAssembly machine code written directly as hex bytes, with no compiler or assembler, and a verifier checks every edit. It is a research project from Vercel Labs.",
    category: "Developer tools",
    audience: ["Program authors", "Agent developers"],
    useCases: [
      "Write and edit machine code programs directly",
      "Verify an executable image before it is accepted",
      "Run a verified leaf in an isolated guest and trace it",
    ],
  },
  api: {
    siteOpenApiUrl: "/openapi.json",
  },
  links: [
    {
      label: "zerolang source",
      href: `https://github.com/${github.owner}/${github.repo}`,
      description: "Source repository for zerolang and the evaluator",
    },
  ],
} satisfies GeistdocsAgentReadinessConfig;

export const translations = {
  en: {
    displayName: "English",
  },
};

export const basePath: string | undefined = undefined;

/**
 * Unique identifier for this site, used in markdown request tracking analytics.
 */
export const siteId: string | undefined = "zerolang-docs";
