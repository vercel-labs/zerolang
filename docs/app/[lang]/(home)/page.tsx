import { GeistSerif } from "geist/font/serif";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Hex } from "./components/hex";
import { Window } from "./components/window";

const title = "zerolang";
const description =
  "zerolang is a development system for programs written directly as hex machine code. An agent writes the bytes that run, with no source language, compiler, assembler, or linker, and a verifier checks every edit. It is a research project from Vercel Labs.";

export const generateMetadata = async ({
  params,
}: PageProps<"/[lang]">): Promise<Metadata> => {
  const { lang } = await params;

  return {
    title,
    description,
    alternates: config.siteUrl
      ? { canonical: getLocalizedPath(lang, "/") }
      : {},
    openGraph: {
      title,
      description,
      type: "website",
      ...(config.siteUrl ? { url: getLocalizedPath(lang, "/") } : {}),
    },
  };
};

const label = "text-[11px] uppercase tracking-[0.2em] text-gray-900";
// Headings and figures are set in Geist Serif. Everything else is Geist Sans and Geist Mono.
const serif = "font-(family-name:--font-geist-serif) font-normal";
const h2 = `text-balance text-[40px] leading-none tracking-[-0.035em] sm:text-[56px] ${serif}`;
const statement =
  "text-balance text-2xl leading-8 font-[450] tracking-[-0.04em] text-gray-900";
const pill =
  "flex h-10 items-center rounded-full border border-gray-alpha-400 px-5 text-base font-medium transition-colors hover:bg-gray-alpha-200";
// A soft light behind each window, as if it were lit from above.
const lit =
  "bg-[radial-gradient(45%_50%_at_50%_50%,var(--color-gray-alpha-200),transparent)]";

const repository = "https://github.com/vercel-labs/zerolang";

// The 25-byte leaf the docs use throughout. The verifier accepts it (test/docs-examples.test.ts).
const leafSum = [
  ["0000", "31 c0", "xor eax, eax"],
  ["0002", "48 85 f6", "test rsi, rsi"],
  ["0005", "74 11", "jz 0018"],
  ["0007", "31 d2", "xor edx, edx"],
  ["0009", "0f b6 0c 17", "movzx ecx, byte [rdi+rdx]"],
  ["000d", "48 01 c8", "add rax, rcx"],
  ["0010", "48 ff c2", "inc rdx"],
  ["0013", "48 39 f2", "cmp rdx, rsi"],
  ["0016", "72 f1", "jb 0009"],
  ["0018", "c3", "ret"],
] as const;
const leafBytes = leafSum.flatMap(([, bytes]) => bytes.split(" "));

// What `zerolang-eval verify-leaf` reported for that leaf, field by field.
const verdict = [
  ["code", "verified"],
  ["bytes", "25"],
  ["instructions", "10"],
  ["loops", "1"],
  ["branches", "2"],
  ["second decoder", "objdump, 10 of 10 agree"],
] as const;

// What has been measured: each is a count or a measurement, never an estimate.
const measured = [
  {
    name: "Compilers or assemblers",
    value: "0",
    unit: "",
    about: "Between the agent and the bytes that run",
  },
  {
    name: "To verify an edit",
    value: "~5",
    unit: "ms",
    about: "The verifier's time per edit in the latest round",
  },
  {
    name: "Hidden wrong answers",
    value: "0",
    unit: "",
    about: "Accepted edits that failed unseen tests in the latest round",
  },
] as const;

// Why the program is hex and not assembly or C, each measured or fixed by the contract.
const removed = [
  [
    "No translator to trust",
    "An assembler still chooses encodings, jump widths, and padding, and a linker places the result. With hex, the bytes the agent writes are the bytes that are verified and run.",
  ],
  [
    "Edits happen in place",
    "An edit replaces bytes of equal length at a declared offset. Nothing else in the program moves, so there is no relocation and no relinking.",
  ],
  [
    "No build step",
    "An edit is verified in about 5 ms and is then ready to run. In the same runs, C's compile and link took from about 65 ms on the small program to about 0.85 s on the slow-build tasks.",
  ],
  [
    "No dependencies",
    "A program is one static executable with no dynamic imports. Running it needs no runtime, libc, or package manager.",
  ],
] as const;

// What the speed runs found, beside the chart.
const findings = [
  [
    "The model accounts for the time",
    "The verifier took about 5 ms per edit and the C compile about 65 ms. The rest of each edit is the model, and most of hex's extra time goes to working out instruction encodings.",
  ],
  [
    "One setup looked faster than C",
    "On one model, hex edits finished sooner than C edits. An independent re-run reproduced the numbers and traced the gap to C's build step, which hex doesn't have. The model wrote hex no faster.",
  ],
  [
    "Logs aren't published yet",
    "These runs are exploratory. Their harness and per-task logs aren't in the repository, so you can't reproduce these numbers from it today.",
  ],
] as const;

const intent = `# leaf_sum

App prints, in decimal on one line, the sum
of the bytes read from stdin.

## Behavior

- Read up to 4096 bytes from stdin.
- Treat each byte as an unsigned value
  from 0 to 255.
- Print the total in decimal, then a newline.

## Rulings

- Empty input prints 0, not an error.`;

// Three leaves the verifier refused, and what it said. Each was run as shown.
const refused = [
  {
    hex: "31 c0 48 ff c0 eb fb",
    code: "non-monotone-back-edge",
    message:
      "the counter has no bounded value at its update, so a wrap cannot be ruled out",
  },
  {
    hex: "0f 05 c3",
    code: "opcode-not-allowed",
    message: "syscall: raw system calls are not part of the leaf ABI",
  },
  {
    hex: "0f b6 04 37 c3",
    code: "illegal-memory-access",
    message: "this read can pass the maximum input size",
  },
] as const;

// Median seconds per accepted edit at low reasoning effort: 15 tasks per model on a small
// program, the same model on each side.
const speed = [
  { model: "openai/gpt-6.3-astra", hex: 4.2, assembly: 2.3, c: 1.8 },
  { model: "anthropic/claude-opus-5.5", hex: 6.6, assembly: 2.2, c: 2.2 },
  {
    model: "deepseek/deepseek-v4.1-flash-1017",
    hex: 6.4,
    assembly: 3.1,
    c: 0.7,
  },
  { model: "google/gemini-4-neon", hex: 17.2, assembly: 7.5, c: 5.4 },
] as const;
const slowest = Math.max(...speed.map((row) => row.hex));

const runsToday = [
  [
    "verify-leaf",
    "Checks one leaf: decoding, the instruction allowlist, loop bounds, memory access, and a second decoder's agreement.",
  ],
  [
    "run-leaf",
    "Runs a verified leaf in an isolated guest under seccomp, with time and memory limits set from outside.",
  ],
  [
    "trace-leaf",
    "The same run with every instruction's registers, and the first step where a prediction and the machine disagree.",
  ],
] as const;

const notYet = [
  [
    "observe and edit",
    "The contract defines them as the only read and write paths for a whole program. The command line doesn't have them yet.",
  ],
  [
    "The catalog",
    "Audited routines a program can call. The format is defined, and the tree has no bundles.",
  ],
  [
    "A release",
    "There is nothing to install. The evaluator builds from source, for Linux on x86-64 only.",
  ],
] as const;

/** A section's heading, with what it claims and where to read more beside it. */
const Head = ({
  title,
  lead,
  children,
  href,
  link,
}: {
  title: string;
  lead: string;
  children: ReactNode;
  href: string;
  link: string;
}) => (
  <div className="grid items-start gap-x-16 gap-y-8 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
    <h2 className={h2}>{title}</h2>
    <div className="max-w-[460px] xl:pt-2">
      <p className={statement}>
        <span className="text-gray-1000">{lead}</span> {children}
      </p>
      <Link
        className="mt-5 inline-block font-medium text-sm underline-offset-4 hover:underline"
        href={href}
        prefetch={true}
      >
        {link}
      </Link>
    </div>
  </div>
);

/** One bar of the speed chart, to scale, with its value beside it. */
const Bar = ({
  label,
  seconds,
  tone,
}: {
  label: string;
  seconds: number;
  tone: string;
}) => (
  <span className="flex items-center gap-3">
    <span className="w-16 shrink-0 text-gray-900">{label}</span>
    <span
      className={`h-1.5 min-w-1 rounded-full ${tone}`}
      style={{ width: `${(seconds / slowest) * 62}%` }}
    />
    <span className="font-mono text-gray-1000">{seconds.toFixed(1)} s</span>
  </span>
);

const HomePage = async ({ params }: PageProps<"/[lang]">) => {
  const { lang } = await params;
  const path = (href: string) => getLocalizedPath(lang, href);

  return (
    <div
      className={`mx-auto mt-(--fd-nav-height) w-full max-w-[1440px] px-6 ${GeistSerif.variable}`}
    >
      <section className={`pt-16 pb-24 sm:pt-24 ${lit}`}>
        <div className="grid items-end gap-8 lg:grid-cols-[minmax(0,1fr)_400px]">
          <h1
            className={`max-w-[860px] text-balance text-[44px]! leading-none! tracking-[-0.035em]! sm:text-[64px]! ${serif}`}
          >
            A development system for programs written directly as hex machine
            code
          </h1>
          <div>
            <p className={statement}>
              <span className="text-gray-1000">
                No compiler, assembler, or linker.
              </span>{" "}
              An agent writes the bytes that run, and a verifier checks every
              edit before it is accepted.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link className={pill} href={path("/docs")} prefetch={true}>
                Read the docs
              </Link>
              <a className={pill} href={repository}>
                View the source
              </a>
            </div>
          </div>
        </div>
        <div className="mt-12 grid gap-5 sm:mt-16 md:grid-cols-3 xl:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))]">
          <Window className="md:col-span-3 xl:col-span-1" title="app">
            <Hex className="p-5" lines={leafSum} />
          </Window>
          {measured.map((item) => (
            <div
              className="flex flex-col rounded-xl border border-gray-alpha-400 bg-background-100 p-5"
              key={item.name}
            >
              <h3 className="text-gray-900 text-sm">{item.name}</h3>
              <p
                className={`mt-8 text-[72px] leading-none tracking-[-0.03em] ${serif}`}
              >
                {item.value}
                {item.unit ? (
                  <span className="ml-1.5 text-2xl text-gray-900">
                    {item.unit}
                  </span>
                ) : null}
              </p>
              <p className="mt-auto pt-8 font-mono text-gray-900 text-xs leading-5">
                {item.about}
              </p>
            </div>
          ))}
        </div>
        <p className="mt-3 text-gray-900 text-sm">
          A whole leaf: 25 bytes that sum the bytes of their input. The
          verifier reads only the hex. The offsets and comments are for the
          author.
        </p>
      </section>

      <section className="py-24 sm:py-32">
        <Head
          href={path("/docs#the-premise")}
          lead="Source code exists so that people can read programs."
          link="Read the premise"
          title="Why write machine code directly"
        >
          zerolang assumes an agent reads and writes all of a program&apos;s
          code, so the agent edits the executable and people read the intent.
        </Head>
        <div className="mt-12 grid items-stretch gap-5 sm:mt-16 lg:grid-cols-2">
          <Window note="Read by people" title="intent.md">
            <pre className="overflow-x-auto p-5 font-mono text-[13px] text-gray-1000 leading-6">
              {intent}
            </pre>
          </Window>
          <Window note="Read and written by agents" title="app">
            <Hex className="p-5 leading-6!" lines={leafSum} />
          </Window>
        </div>
        <p className="mt-3 max-w-[760px] text-pretty text-gray-900 text-sm">
          Two problems stand between this and practical use, and the project
          works on both: nobody reviews machine code line by line, so a
          verifier has to, and programs larger than one 128-byte leaf
          don&apos;t run yet.
        </p>
      </section>

      <section className={`py-24 sm:py-32 ${lit}`}>
        <Head
          href={path("/docs/program-format#app")}
          lead="Nothing sits between the agent and the bytes."
          link="Read the program format"
          title="Why hex and not assembly"
        >
          Assembly is a format made for people, and it still needs an
          assembler and a linker. The project tests whether agents need
          either.
        </Head>
        <ul className="mt-12 grid gap-5 sm:mt-16 md:grid-cols-2 xl:grid-cols-4">
          {removed.map(([name, about]) => (
            <li
              className="rounded-xl border border-gray-alpha-400 bg-background-100 p-5"
              key={name}
            >
              <h3 className="font-[450] text-xl tracking-[-0.03em]">{name}</h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                {about}
              </p>
            </li>
          ))}
        </ul>
      </section>

      <section className="py-24 sm:py-32">
        <Head
          href={path("/docs/program-format#what-verification-checks")}
          lead="The verifier refuses what it can't prove."
          link="Read what the verifier checks"
          title="Every edit is verified before it is accepted"
        >
          It checks each instruction against an allowlist, bounds the loop and
          the memory reads, and requires a second decoder to agree.
        </Head>
        <div className="mt-12 grid items-stretch gap-5 sm:mt-16 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <Window note="exit 0" title="Accepted">
            <dl className="divide-y divide-gray-alpha-400 px-5">
              {verdict.map(([field, value]) => (
                <div
                  className="flex items-baseline justify-between gap-6 py-3 text-sm"
                  key={field}
                >
                  <dt className="text-gray-900">{field}</dt>
                  <dd className="text-right font-mono text-[13px] text-gray-1000">
                    {value}
                  </dd>
                </div>
              ))}
            </dl>
          </Window>
          <Window note="exit 1" title="Refused">
            <div className="space-y-5 overflow-x-auto p-5 font-mono text-[13px] leading-6">
              {refused.map((leaf) => (
                <div key={leaf.code}>
                  <p className="whitespace-nowrap text-gray-1000">
                    <span className="text-gray-900">$ </span>
                    zerolang-eval verify-leaf --hex &quot;{leaf.hex}&quot;
                  </p>
                  <p className="whitespace-nowrap text-red-900">{leaf.code}</p>
                  <p className="whitespace-nowrap text-gray-900">
                    {leaf.message}
                  </p>
                </div>
              ))}
            </div>
          </Window>
        </div>
        <p className="mt-3 text-gray-900 text-sm">
          The verifier&apos;s report for the 25-byte leaf, and three leaves it
          refused, with the code and message it printed for each.
        </p>
      </section>

      <section className={`py-24 sm:py-32 ${lit}`}>
        <Head
          href={path("/docs/measurements")}
          lead="Hex is slower to write than C today, on all four models measured."
          link="See every measurement"
          title="Where speed stands"
        >
          The same model writes each format, and speed is measured again each
          round.
        </Head>
        <div className="mt-12 grid items-start gap-x-16 gap-y-10 sm:mt-16 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <Window title="Median seconds per edit">
            <dl className="space-y-6 p-5">
              {speed.map((row) => (
                <div key={row.model}>
                  <dt className="font-mono text-gray-1000 text-xs">
                    {row.model}
                  </dt>
                  <dd className="mt-2 space-y-1.5 text-xs">
                    <Bar label="Hex" seconds={row.hex} tone="bg-gray-1000" />
                    <Bar
                      label="Assembly"
                      seconds={row.assembly}
                      tone="bg-gray-700"
                    />
                    <Bar label="C" seconds={row.c} tone="bg-gray-alpha-500" />
                  </dd>
                </div>
              ))}
            </dl>
            <p className="border-gray-alpha-400 border-t px-5 py-4 text-gray-900 text-xs leading-5">
              15 edit tasks per model on a small program at low reasoning
              effort, counting accepted edits, with 0 hidden wrong answers. Assembly is faster to write than hex today, and
              zerolang doesn&apos;t accept it as input.
            </p>
          </Window>
          <ul className="space-y-10 xl:pt-4">
            {findings.map(([name, about]) => (
              <li key={name}>
                <h3 className="font-[450] text-xl tracking-[-0.03em]">
                  {name}
                </h3>
                <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                  {about}
                </p>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="py-24 sm:py-32">
        <Head
          href={path("/docs/cli")}
          lead="Three commands, each for one leaf."
          link="Read the CLI reference"
          title="What runs today"
        >
          Whole programs, observe, and edit are defined in the artifact
          contract and aren&apos;t implemented.
        </Head>
        <ul className="mt-12 grid gap-5 sm:mt-16 md:grid-cols-2 xl:grid-cols-3">
          {runsToday.map(([name, about]) => (
            <li
              className="rounded-xl border border-gray-alpha-400 bg-background-100 p-5"
              key={name}
            >
              <h3 className="font-mono text-sm">{name}</h3>
              <p className="mt-2 text-pretty text-gray-900 text-sm leading-6">
                {about}
              </p>
            </li>
          ))}
          {notYet.map(([name, about]) => (
            <li
              className="rounded-xl border border-gray-alpha-400 border-dashed p-5"
              key={name}
            >
              <h3 className="flex items-center gap-2 font-medium text-sm">
                {name}
                <span className="rounded-full border border-gray-alpha-400 px-2 py-0.5 font-normal text-gray-900 text-xs">
                  Not implemented
                </span>
              </h3>
              <p className="mt-2 text-pretty text-gray-900 text-sm leading-6">
                {about}
              </p>
            </li>
          ))}
        </ul>
      </section>

      <section className="flex flex-col items-center py-24 text-center sm:py-40">
        <h2 className={h2}>Run the verifier yourself</h2>
        <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
          <Link
            className={pill}
            href={path("/docs/getting-started")}
            prefetch={true}
          >
            Get started
          </Link>
          <a className={pill} href={repository}>
            View the source
          </a>
        </div>
      </section>
    </div>
  );
};

export default HomePage;
