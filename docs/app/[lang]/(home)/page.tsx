import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Command } from "./components/command";
import { Hex } from "./components/hex";
import { Column, Meander, Panel } from "./components/window";

const title = "zerolang";
const description =
  "zerolang is a research project from Vercel Labs. Its hypothesis is that human-readable code will no longer be a part of software. Agents write programs directly as hex machine code, with no compiler or assembler, and a verifier checks every edit before it is accepted.";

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

// Small capitals, widely spaced, as an inscription is cut.
const inscribed = "text-[11px] uppercase tracking-[0.28em] text-gray-900";
const h2 =
  "text-balance text-[34px] leading-[1.05] font-normal tracking-[-0.045em] sm:text-[48px]";
const statement =
  "text-pretty text-lg leading-7 tracking-[-0.01em] text-gray-900 sm:text-xl sm:leading-8";
const button =
  "flex h-10 items-center border border-gray-alpha-400 px-5 text-sm font-medium transition-colors hover:bg-gray-alpha-200";
const prose = "text-pretty text-base leading-7 text-gray-900";
const h3 = "text-lg font-medium tracking-[-0.02em]";

const clone = "git clone https://github.com/vercel-labs/zerolang";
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
      "Nothing translates the program. The agent writes the bytes that run.",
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

/** A section, as a paper numbers them: a Greek key, its numeral and name, its claim, then its body. */
const Section = ({
  numeral,
  name,
  heading,
  lead,
  href,
  link,
  children,
}: {
  numeral: string;
  name: string;
  heading: ReactNode;
  lead: ReactNode;
  href?: string;
  link?: string;
  children: ReactNode;
}) => (
  <section>
    <Meander />
    <div className="py-24 sm:py-32">
      <div className="mx-auto flex max-w-[760px] flex-col items-center text-center">
        <p className={inscribed}>
          {numeral}
          <span className="mx-3 text-gray-alpha-600">·</span>
          {name}
        </p>
        <h2 className={`mt-8 ${h2}`}>{heading}</h2>
        <p className={`mt-6 max-w-[620px] ${statement}`}>{lead}</p>
        {href && link ? (
          <Link
            className="mt-6 font-medium text-sm underline underline-offset-4"
            href={href}
            prefetch={true}
          >
            {link}
          </Link>
        ) : null}
      </div>
      <div className="mt-14 sm:mt-20">{children}</div>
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
    <div className="mx-auto mt-(--fd-nav-height) w-full max-w-[1280px] px-6">
      {/* The hero is a temple front: an entablature, two columns, and its steps. */}
      <section className="pt-10 pb-24 sm:pt-16 sm:pb-32">
        <div className="border-gray-alpha-400 border-y py-3 text-center">
          <p className={inscribed}>
            Vercel Labs
            <span className="mx-3 text-gray-alpha-600">·</span>
            Research
            <span className="mx-3 text-gray-alpha-600">·</span>
            MMXXVI
          </p>
        </div>
        <div className="mt-1 border-gray-alpha-400 border-t" />

        <div className="flex items-stretch justify-between gap-8">
          <div className="hidden lg:block">
            <Column bytes={leafBytes} />
          </div>
          <div className="flex min-w-0 flex-1 flex-col items-center py-16 text-center sm:py-24">
            <p className={inscribed}>Hypothesis</p>
            <h1 className="mt-8 max-w-[820px] text-balance font-normal! text-[40px]! leading-[1.02]! tracking-[-0.05em]! sm:text-[64px]!">
              Human-readable code will no longer be a part of software
            </h1>
            <p className={`mt-8 max-w-[600px] ${statement}`}>
              <span className="text-gray-1000">
                zerolang is the experiment.
              </span>{" "}
              Agents write programs directly as machine code, with no compiler
              or assembler, and a verifier checks every edit before it is
              accepted.
            </p>
            <div className="mt-10 flex max-w-full flex-wrap items-center justify-center gap-3">
              <Command>{clone}</Command>
              <Link className={button} href={path("/docs")} prefetch={true}>
                Read the docs
              </Link>
            </div>
          </div>
          <div className="hidden lg:block">
            <Column bytes={leafBytes} />
          </div>
        </div>

        <div className="mx-6 border-gray-alpha-400 border-t" />
        <div className="mx-3 mt-1.5 border-gray-alpha-400 border-t" />
        <div className="mt-1.5 border-gray-alpha-400 border-t" />

        <dl className="mt-16 grid border-gray-alpha-400 border-y md:grid-cols-3 md:divide-x md:divide-gray-alpha-400">
          {measured.map((item) => (
            <div
              className="flex flex-col items-center border-gray-alpha-400 border-b px-6 py-10 text-center last:border-b-0 md:border-b-0"
              key={item.name}
            >
              <dt className={inscribed}>{item.name}</dt>
              <dd className="mt-6 font-normal text-[72px] leading-none tracking-[-0.05em]">
                {item.value}
                {item.unit ? (
                  <span className="ml-1.5 text-2xl text-gray-900 tracking-[-0.03em]">
                    {item.unit}
                  </span>
                ) : null}
              </dd>
              <dd className="mt-6 max-w-[300px] text-pretty text-gray-900 text-sm leading-5">
                {item.about}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      <Section
        heading={
          <>
            Agents read the bytes.
            <br />
            People read the intent.
          </>
        }
        lead="Source code exists so that people can read and change programs. When an agent does the reading and the changing, the source is a step that only the compiler needs."
        name="Premise"
        numeral="I"
      >
        <div className="grid items-stretch gap-5 lg:grid-cols-2">
          <Panel note="What people read" title="intent.md">
            <pre className="overflow-x-auto p-6 font-mono text-[13px] text-gray-1000 leading-6">
              {intent}
            </pre>
          </Panel>
          <Panel note="What agents read and write" title="app">
            <Hex className="p-6 leading-6!" lines={leafSum} />
          </Panel>
        </div>
        <div className="mx-auto mt-14 grid max-w-[1000px] gap-x-12 gap-y-6 md:grid-cols-3">
          <p className={prose}>
            A zerolang program has no source. The agent writes the executable
            itself, as hex.
          </p>
          <p className={prose}>
            What people read gets plainer in turn: an intent, in ordinary
            language, that says what the program must do and what was ruled
            where that was unclear.
          </p>
          <p className={prose}>
            Six months ago, models couldn&apos;t do this. Now they can. What is
            still missing is verification and scale, and this project works on
            both.
          </p>
        </div>
      </Section>

      <Section
        heading={
          <>
            Every edit is checked
            <br />
            before it counts
          </>
        }
        href={path("/docs/program-format")}
        lead="Nobody reviews machine code line by line, so a machine has to. The verifier rejects any fact it cannot prove, and a rejected edit changes nothing."
        link="Read what the verifier checks"
        name="Verification"
        numeral="II"
      >
        <div className="grid items-stretch gap-5 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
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
        <p className="mt-4 text-center text-gray-900 text-sm">
          Left: the verifier&apos;s report for the 25-byte leaf above. Right:
          three leaves it refused, with the code and message it printed.
        </p>
        <ul className="mx-auto mt-14 grid max-w-[1000px] gap-x-12 gap-y-8 md:grid-cols-3">
          <li>
            <h3 className={h3}>Proved, then run</h3>
            <p className={`mt-2 ${prose}`}>
              Only a verified leaf reaches the isolated guest that runs it.
            </p>
          </li>
          <li>
            <h3 className={h3}>Two decoders</h3>
            <p className={`mt-2 ${prose}`}>
              A leaf is decoded twice. If the decoders disagree, or the second
              is missing, the leaf is refused.
            </p>
          </li>
          <li>
            <h3 className={h3}>Small on purpose</h3>
            <p className={`mt-2 ${prose}`}>
              A v1 leaf is at most 128 bytes with one bounded loop. Scale is the
              open problem.
            </p>
          </li>
        </ul>
      </Section>

      <Section
        heading={
          <>
            Hex is slower
            <br />
            to write than C
          </>
        }
        href={path("/docs/measurements")}
        lead="Slower than C today, measured each round. We publish what we measure, including the results that went against the hypothesis."
        link="See every measurement"
        name="Results"
        numeral="III"
      >
        <div className="grid items-start gap-x-16 gap-y-12 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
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
              15 edit tasks per model on a small program, the same model on
              each side, 0 hidden wrong answers. Assembly is a measuring stick
              here, not an input zerolang accepts.
            </p>
          </Panel>
          <ul className="space-y-10">
            <li>
              <h3 className={h3}>Where the time goes</h3>
              <p className={`mt-2 ${prose}`}>
                Not into tools. The verifier took about 5 ms and the C compile
                about 65 ms. The model accounts for the rest, and most of
                hex&apos;s extra time is working out instruction encodings.
              </p>
            </li>
            <li>
              <h3 className={h3}>One setup beat C, and it didn&apos;t hold</h3>
              <p className={`mt-2 ${prose}`}>
                On one model, hex edits came out faster than C. An independent
                re-run reproduced the numbers and found the cause: hex skipped
                C&apos;s build. The model wasn&apos;t writing faster.
              </p>
            </li>
            <li>
              <h3 className={h3}>No logs published yet</h3>
              <p className={`mt-2 ${prose}`}>
                These are exploratory runs. Their harness and per-task logs
                aren&apos;t in the repository yet, so you can&apos;t check
                these numbers yourself today.
              </p>
            </li>
          </ul>
        </div>
      </Section>

      <Section
        heading={
          <>
            What works,
            <br />
            and what doesn&apos;t yet
          </>
        }
        href={path("/docs/cli")}
        lead="Three commands run today. They verify, run and trace one leaf. Whole programs come next."
        link="Read the CLI reference"
        name="Status"
        numeral="IV"
      >
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel title="In the tree">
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
          <Panel className="border-dashed bg-transparent!" title="Not yet">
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
      </Section>

      <section>
        <Meander />
        <div className="flex flex-col items-center py-24 text-center sm:py-36">
          <p className={inscribed}>
            V<span className="mx-3 text-gray-alpha-600">·</span>
            Method
          </p>
          <h2 className={`mt-8 ${h2}`}>Run the verifier yourself</h2>
          <div className="mt-10 flex max-w-full flex-wrap items-center justify-center gap-3">
            <Command>{clone}</Command>
            <Link
              className={button}
              href={path("/docs/getting-started")}
              prefetch={true}
            >
              Get started
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
};

export default HomePage;
