import { GeistSerif } from "geist/font/serif";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Hex } from "./components/hex";
import { Panel } from "./components/window";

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
const h2 = `text-balance text-[30px] leading-[1.1] tracking-[-0.02em] sm:text-[40px] ${serif}`;
const lead =
  "text-pretty text-lg leading-7 tracking-[-0.01em] text-gray-900 sm:text-xl sm:leading-8";
const button =
  "flex h-10 items-center border border-gray-alpha-400 px-5 text-sm font-medium transition-colors hover:bg-gray-alpha-200";
const prose = "text-pretty text-base leading-7 text-gray-900";
const h3 = "text-base font-medium tracking-[-0.01em]";
const link = "font-medium text-sm underline underline-offset-4";

const repository = "https://github.com/vercel-labs/zerolang";
// The day of the runs every number on this page comes from.
const measuredOn = "December 13, 2026";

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
    value: "0",
    unit: "",
    name: "Compilers or assemblers",
    about:
      "Between the agent and the bytes that run. A program has no source language and no linker either.",
  },
  {
    value: "~5",
    unit: "ms",
    name: "To verify an edit",
    about: `The verifier's time per edit in the runs of ${measuredOn}.`,
  },
  {
    value: "0",
    unit: "",
    name: "Hidden wrong answers",
    about: `Edits accepted but wrong on tests the model never saw, across every run of ${measuredOn}.`,
  },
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

/** A section: its number and name in the margin, then its heading, lead, and body. */
const Section = ({
  number,
  name,
  heading,
  children,
}: {
  number: string;
  name: string;
  heading: string;
  children: ReactNode;
}) => (
  <section className="grid gap-x-12 gap-y-6 border-gray-alpha-400 border-t py-16 sm:py-24 lg:grid-cols-[200px_minmax(0,1fr)]">
    <p className={label}>
      <span className="font-mono text-gray-700">{number}</span>
      <span className="ml-4">{name}</span>
    </p>
    <div className="min-w-0">
      <h2 className={h2}>{heading}</h2>
      {children}
    </div>
  </section>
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
      className={`h-1.5 min-w-1 ${tone}`}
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
      className={`mx-auto mt-(--fd-nav-height) w-full max-w-[1120px] px-6 ${GeistSerif.variable}`}
    >
      <section className="py-20 sm:py-32">
        <p className={label}>Vercel Labs research</p>
        <h1
          className={`mt-8 max-w-[900px] text-balance text-[40px]! leading-[1.05]! tracking-[-0.025em]! sm:text-[64px]! ${serif}`}
        >
          A development system for programs written directly as hex machine
          code
        </h1>
        <p className={`mt-8 max-w-[680px] ${lead}`}>
          In zerolang, an agent writes the bytes that run. A program has no
          source language, compiler, assembler, or linker, and a verifier
          checks every edit before it is accepted.
        </p>
        <div className="mt-10 flex max-w-full flex-wrap items-center gap-3">
          <Link className={button} href={path("/docs")} prefetch={true}>
            Read the docs
          </Link>
          <a className={button} href={repository}>
            View the source
          </a>
        </div>

        <dl className="mt-20 grid border-gray-alpha-400 border-y sm:mt-28 md:grid-cols-3 md:divide-x md:divide-gray-alpha-400">
          {measured.map((item) => (
            <div
              className="border-gray-alpha-400 border-b py-8 last:border-b-0 md:border-b-0 md:px-8 md:first:pl-0"
              key={item.name}
            >
              <dt className={label}>{item.name}</dt>
              <dd
                className={`mt-5 text-[56px] leading-none tracking-[-0.02em] ${serif}`}
              >
                {item.value}
                {item.unit ? (
                  <span className="ml-1.5 text-gray-900 text-xl tracking-[-0.03em]">
                    {item.unit}
                  </span>
                ) : null}
              </dd>
              <dd className="mt-5 max-w-[300px] text-pretty text-gray-900 text-sm leading-5">
                {item.about}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      <Section
        heading="Why write machine code directly"
        name="Premise"
        number="01"
      >
        <div className="mt-6 max-w-[680px] space-y-5">
          <p className={prose}>
            Source code exists so that people can read and change programs,
            and a compiler, an assembler, and a linker turn it into the bytes
            that run. zerolang assumes that an agent reads and writes all of a
            program&apos;s code. With no person reading the code, the agent
            edits the executable itself, and the executable is the only copy
            of the program.
          </p>
          <p className={prose}>
            People read <code className="font-mono text-[14px]">intent.md</code>{" "}
            instead. It records in plain language what the program must do,
            its limits, and the ruling made wherever the intent was ambiguous.
          </p>
          <p className={prose}>
            Two problems stand between this and practical use, and the project
            works on both. Nobody reviews machine code line by line, so a
            verifier has to check each edit. A v1 leaf is also small, at most
            128 bytes with one bounded loop, and programs larger than one leaf
            don&apos;t run yet.
          </p>
        </div>
        <div className="mt-12 grid items-stretch gap-5 lg:grid-cols-2">
          <Panel note="Read by people" title="intent.md">
            <pre className="overflow-x-auto p-6 font-mono text-[13px] text-gray-1000 leading-6">
              {intent}
            </pre>
          </Panel>
          <Panel note="Read and written by agents" title="app">
            <Hex className="p-6 leading-6!" lines={leafSum} />
          </Panel>
        </div>
        <p className="mt-4 text-gray-900 text-sm">
          The intent for a program that sums its input, and the 25-byte leaf
          that does the summing. The verifier reads only the hex bytes. The
          offsets and comments are for the author.
        </p>
      </Section>

      <Section
        heading="The verifier checks every edit before it is accepted"
        name="Verification"
        number="02"
      >
        <p className={`mt-6 max-w-[680px] ${prose}`}>
          The verifier decodes a leaf, checks each instruction against an
          allowlist, and proves that its loop is bounded and its memory reads
          stay inside the input. A second decoder must agree with the first.
          When the verifier can&apos;t prove one of these, it refuses the leaf,
          and only a verified leaf reaches the isolated guest that runs it.
        </p>
        <div className="mt-12 grid items-stretch gap-5 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <Panel note="Exit 0" title="Accepted">
            <dl className="divide-y divide-gray-alpha-400 px-6">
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
          </Panel>
          <Panel note="Exit 1" title="Refused">
            <div className="space-y-5 overflow-x-auto p-6 font-mono text-[13px] leading-6">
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
          </Panel>
        </div>
        <p className="mt-4 text-gray-900 text-sm">
          The verifier&apos;s report for the 25-byte leaf above, and three
          leaves it refused, with the code and message it printed for each.
        </p>
        <Link
          className={`mt-8 inline-block ${link}`}
          href={path("/docs/program-format")}
          prefetch={true}
        >
          Read what the verifier checks
        </Link>
      </Section>

      <Section
        heading="Hex is slower to write than C today"
        name="Measurements"
        number="03"
      >
        <p className={`mt-6 max-w-[680px] ${prose}`}>
          In the runs of {measuredOn}, the same model took longer per accepted
          edit in hex than in C in most setups. Across all of them, hex was 3.2×
          slower. Speed is measured again each round.
        </p>
        <div className="mt-12 grid items-start gap-x-12 gap-y-10 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <Panel
            note={measuredOn}
            title="Median seconds per accepted edit, low effort"
          >
            <dl className="space-y-6 p-6">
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
            <p className="border-gray-alpha-400 border-t px-6 py-4 text-gray-900 text-xs leading-5">
              15 edit tasks per model on a small program, with the same model
              writing each format, and 0 hidden wrong answers. Assembly is a
              comparison only. zerolang doesn&apos;t accept it as input.
            </p>
          </Panel>
          <ul className="space-y-8">
            <li>
              <h3 className={h3}>The model accounts for the time</h3>
              <p className={`mt-2 ${prose}`}>
                The verifier took about 5 ms per edit and the C compile about
                65 ms. The rest of each edit is the model, and most of
                hex&apos;s extra time goes to working out instruction
                encodings.
              </p>
            </li>
            <li>
              <h3 className={h3}>One setup that looked faster than C</h3>
              <p className={`mt-2 ${prose}`}>
                On one model, hex edits finished sooner than C edits. An
                independent re-run reproduced the numbers and traced the gap
                to C&apos;s build step, which hex doesn&apos;t have. The model
                wrote hex no faster.
              </p>
            </li>
            <li>
              <h3 className={h3}>Logs aren&apos;t published yet</h3>
              <p className={`mt-2 ${prose}`}>
                These runs are exploratory. Their harness and per-task logs
                aren&apos;t in the repository, so you can&apos;t reproduce
                these numbers from it today.
              </p>
            </li>
          </ul>
        </div>
        <Link
          className={`mt-8 inline-block ${link}`}
          href={path("/docs/measurements")}
          prefetch={true}
        >
          See every measurement
        </Link>
      </Section>

      <Section heading="What runs today" name="Status" number="04">
        <p className={`mt-6 max-w-[680px] ${prose}`}>
          The evaluator builds from source for Linux on x86-64 and has three
          commands, each of which works on one leaf. Whole programs,{" "}
          <code className="font-mono text-[14px]">observe</code>, and{" "}
          <code className="font-mono text-[14px]">edit</code> are defined in
          the artifact contract and aren&apos;t implemented.
        </p>
        <div className="mt-12 grid gap-5 lg:grid-cols-2">
          <Panel title="Implemented">
            <ul className="divide-y divide-gray-alpha-400 px-6">
              {runsToday.map(([name, about]) => (
                <li className="py-5" key={name}>
                  <p className="font-mono text-gray-1000 text-sm">{name}</p>
                  <p className="mt-1 text-pretty text-gray-900 text-sm leading-6">
                    {about}
                  </p>
                </li>
              ))}
            </ul>
          </Panel>
          <Panel className="border-dashed bg-transparent!" title="Not implemented">
            <ul className="divide-y divide-gray-alpha-400 px-6">
              {notYet.map(([name, about]) => (
                <li className="py-5" key={name}>
                  <p className="font-medium text-gray-1000 text-sm">{name}</p>
                  <p className="mt-1 text-pretty text-gray-900 text-sm leading-6">
                    {about}
                  </p>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
        <Link
          className={`mt-8 inline-block ${link}`}
          href={path("/docs/cli")}
          prefetch={true}
        >
          Read the CLI reference
        </Link>
      </Section>

      <Section heading="Run the verifier yourself" name="Start" number="05">
        <p className={`mt-6 max-w-[680px] ${prose}`}>
          The getting-started guide builds the evaluator from source and
          verifies the leaf on this page. You need Linux on x86-64, or a
          container that provides it.
        </p>
        <div className="mt-8 flex max-w-full flex-wrap items-center gap-3">
          <Link
            className={button}
            href={path("/docs/getting-started")}
            prefetch={true}
          >
            Get started
          </Link>
        </div>
      </Section>
    </div>
  );
};

export default HomePage;
