import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Command } from "./components/command";
import { Hex } from "./components/hex";
import { Window } from "./components/window";

const title = "zerolang";
const description =
  "zerolang is a research project from Vercel Labs. Agents write programs directly as hex machine code, with no compiler or assembler, and a verifier checks every edit before it is accepted.";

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

const h2 =
  "text-balance text-[40px] leading-none font-[450] tracking-[-0.06em] sm:text-[56px]";
const statement =
  "text-balance text-2xl leading-8 font-[450] tracking-[-0.04em] text-gray-900";
const pill =
  "flex h-10 items-center rounded-full border border-gray-alpha-400 px-5 text-base font-medium transition-colors hover:bg-gray-alpha-200";
const prose = "text-pretty text-base leading-7 text-gray-900";
// A soft light behind a section, as if it were lit from above.
const lit =
  "bg-[radial-gradient(45%_50%_at_50%_50%,var(--color-gray-alpha-200),transparent)]";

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

// An excerpt of what `zerolang-eval verify-leaf --file leaf_sum.hex` printed for that leaf.
const verified = `{
  "ok": true,
  "code": "verified",
  "leaf": {
    "bytes": 25,
    "sha256": "sha256:f10bcb72…a292ee7",
    "profile": "zerolang-leaf-v1"
  },
  "facts": {
    "instructions": 10,
    "loops": 1,
    "branches": 2,
    "stackBytes": 0
  },
  "oracle": { "used": true, "name": "objdump", "checked": 10 },
  "disagreements": []
}`;

// What the hero leads with: each is a count or a measurement, never an estimate.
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
    what: "A loop with no bound",
    code: "non-monotone-back-edge",
    message:
      "the counter has no bounded value at its update, so a wrap cannot be ruled out",
  },
  {
    hex: "0f 05 c3",
    what: "A system call",
    code: "opcode-not-allowed",
    message: "syscall: raw system calls are not part of the leaf ABI",
  },
  {
    hex: "0f b6 04 37 c3",
    what: "A read past the input",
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

/** A section's heading, with what it says beside it. */
const Head = ({
  title: heading,
  lead,
  children,
  href,
  link,
}: {
  title: ReactNode;
  lead: string;
  children: ReactNode;
  href?: string;
  link?: string;
}) => (
  <div className="grid items-start gap-x-16 gap-y-8 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
    <h2 className={h2}>{heading}</h2>
    <div className="max-w-[460px] xl:pt-2">
      <p className={statement}>
        <span className="text-gray-1000">{lead}</span> {children}
      </p>
      {href && link ? (
        <Link
          className="mt-5 inline-block font-medium text-sm underline-offset-4 hover:underline"
          href={href}
          prefetch={true}
        >
          {link}
        </Link>
      ) : null}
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
      className={`h-2 min-w-1 rounded-full ${tone}`}
      style={{ width: `${(seconds / slowest) * 62}%` }}
    />
    <span className="text-gray-1000">{seconds.toFixed(1)} s</span>
  </span>
);

const HomePage = async ({ params }: PageProps<"/[lang]">) => {
  const { lang } = await params;
  const path = (href: string) => getLocalizedPath(lang, href);

  return (
    <div className="mx-auto mt-(--fd-nav-height) w-full max-w-[1440px] px-6">
      <section className={`pt-16 pb-24 sm:pt-24 ${lit}`}>
        <p className="font-mono text-gray-900 text-sm">
          A research project from Vercel Labs
        </p>
        <div className="mt-6 grid items-end gap-8 lg:grid-cols-[minmax(0,1fr)_540px]">
          <h1 className="text-balance font-normal! text-[44px]! leading-none! tracking-[-0.06em]! sm:text-[64px]!">
            Programs that agents write directly as machine code
          </h1>
          <div>
            <p className={statement}>
              <span className="text-gray-1000">
                No compiler or assembler sits between the agent and the bytes.
              </span>{" "}
              A verifier checks every edit before it is accepted.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Command>{clone}</Command>
              <Link className={pill} href={path("/docs")} prefetch={true}>
                Read the docs
              </Link>
            </div>
          </div>
        </div>

        <div className="mt-12 grid items-stretch gap-5 sm:mt-16 lg:grid-cols-2">
          <Window note="25 bytes" title="leaf_sum.hex">
            <Hex className="p-5" lines={leafSum} />
          </Window>
          <Window
            note="exit 0"
            title="zerolang-eval verify-leaf --file leaf_sum.hex"
          >
            <pre className="overflow-x-auto p-5 font-mono text-[13px] text-gray-1000 leading-[21px]">
              {verified}
            </pre>
          </Window>
        </div>
        <p className="mt-3 text-gray-900 text-sm">
          A whole function: it sums the bytes of its input. On the right, an
          excerpt of the report the verifier printed for it.
        </p>

        <dl className="mt-10 grid gap-5 md:grid-cols-3">
          {measured.map((item) => (
            <div
              className="flex flex-col rounded-xl border border-gray-alpha-400 bg-background-100 p-5"
              key={item.name}
            >
              <dt className="text-gray-900 text-sm">{item.name}</dt>
              <dd className="mt-8 font-[450] text-[64px] leading-none tracking-[-0.06em]">
                {item.value}
                {item.unit ? (
                  <span className="ml-1.5 text-2xl text-gray-900 tracking-[-0.04em]">
                    {item.unit}
                  </span>
                ) : null}
              </dd>
              <dd className="mt-8 text-pretty text-gray-900 text-sm leading-5">
                {item.about}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="py-24 sm:py-32">
        <Head
          lead="We think human-readable code, as we know it, is starting to end."
          title={
            <>
              Agents read the bytes.
              <br />
              People read the intent.
            </>
          }
        >
          This project is an experiment to find out where that goes.
        </Head>
        <div className="mt-12 grid items-start gap-x-16 gap-y-10 sm:mt-16 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <div className="grid items-stretch gap-5 md:grid-cols-2">
            <Window note="people read this" title="intent.md">
              <pre className="overflow-x-auto p-5 font-mono text-[12px] text-gray-1000 leading-6">
                {intent}
              </pre>
            </Window>
            <Window note="agents read and write this" title="app">
              <Hex className="p-5 text-[12px]! leading-6!" lines={leafSum} />
            </Window>
          </div>
          <div className="space-y-5 xl:pt-4">
            <p className={prose}>
              Source code exists so that people can read and change programs.
              When an agent does the reading and the changing, the source is a
              step that only the compiler needs.
            </p>
            <p className={prose}>
              So a zerolang program has no source. The agent writes the
              executable itself, as hex. What people read gets plainer in turn:
              an <code className="font-mono text-gray-1000">intent.md</code>{" "}
              that says, in ordinary language, what the program must do and
              what was ruled where that was unclear.
            </p>
            <p className={prose}>
              Six months ago, models couldn&apos;t do this. Now they can. What
              is still missing is verification and scale, and this project
              exists to work on both.
            </p>
          </div>
        </div>
      </section>

      <section className={`py-24 sm:py-32 ${lit}`}>
        <Head
          href={path("/docs/program-format")}
          lead="Nobody reviews machine code line by line."
          link="Read what the verifier checks"
          title={
            <>
              Every edit is checked
              <br />
              before it counts
            </>
          }
        >
          So the verifier rejects any fact it cannot prove, and a rejected edit
          changes nothing.
        </Head>
        <div className="mt-12 grid items-start gap-x-16 gap-y-10 sm:mt-16 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <Window title="Terminal">
            <div className="space-y-5 overflow-x-auto p-5 font-mono text-[13px] leading-6">
              {refused.map((leaf) => (
                <div key={leaf.code}>
                  <p className="whitespace-nowrap">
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
          <ul className="space-y-10 xl:pt-4">
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                Proved, then run
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                A leaf is decoded twice, by the built-in decoder and by{" "}
                <code className="font-mono text-gray-1000">objdump</code>. If
                they disagree, or the second one is missing, the leaf is
                refused. Only a verified leaf reaches the guest that runs it.
              </p>
            </li>
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                Three refusals, as printed
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                A loop with no bound, a system call, and a read past the
                input. Each line on the left is the code and message from the
                verifier&apos;s JSON report.
              </p>
            </li>
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                Small on purpose
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                A v1 leaf is at most 128 bytes with one bounded loop. Scale is
                the open problem: larger programs are built from ranges like
                this one, and that part is still being built.
              </p>
            </li>
          </ul>
        </div>
      </section>

      <section className="py-24 sm:py-32">
        <Head
          href={path("/docs/measurements")}
          lead="Slower than C today, measured each round."
          link="See every measurement"
          title={
            <>
              Hex is slower
              <br />
              to write than C
            </>
          }
        >
          We publish what we measure, including the results that went against
          us.
        </Head>
        <div className="mt-12 grid items-start gap-x-16 gap-y-10 sm:mt-16 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <div className="rounded-xl border border-gray-alpha-400 bg-background-100 p-5 sm:p-6">
            <h3 className="text-gray-900 text-sm">
              Median seconds per accepted edit, at low reasoning effort
            </h3>
            <dl className="mt-6 space-y-6">
              {speed.map((row) => (
                <div key={row.model}>
                  <dt className="font-mono text-gray-1000 text-xs">
                    {row.model}
                  </dt>
                  <dd className="mt-2 space-y-1.5 font-mono text-xs">
                    <Bar label="hex" seconds={row.hex} tone="bg-gray-1000" />
                    <Bar
                      label="assembly"
                      seconds={row.assembly}
                      tone="bg-gray-700"
                    />
                    <Bar label="C" seconds={row.c} tone="bg-gray-alpha-500" />
                  </dd>
                </div>
              ))}
            </dl>
            <p className="mt-6 text-gray-900 text-xs leading-5">
              {measuredOn}. 15 edit tasks per model on a small program, the
              same model on each side, 0 hidden wrong answers. Assembly is a
              measuring stick here, not an input zerolang accepts.
            </p>
          </div>
          <ul className="space-y-10 xl:pt-4">
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                Where the time goes
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                Not into tools. The verifier took about 5 ms and the C compile
                about 65 ms. The model accounts for the rest, and most of
                hex&apos;s extra time is working out instruction encodings.
              </p>
            </li>
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                One setup beat C, and it didn&apos;t hold
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                On one model, hex edits came out faster than C. An independent
                re-run reproduced the numbers and found the cause: hex skipped
                C&apos;s build. The model wasn&apos;t writing faster.
              </p>
            </li>
            <li>
              <h3 className="font-[450] text-xl tracking-[-0.03em]">
                No logs published yet
              </h3>
              <p className="mt-2 text-pretty text-base text-gray-900 leading-6">
                These are exploratory runs. Their harness and per-task logs
                aren&apos;t in the repository yet, so you can&apos;t check
                these numbers yourself today.
              </p>
            </li>
          </ul>
        </div>
      </section>

      <section className={`py-24 sm:py-32 ${lit}`}>
        <Head
          href={path("/docs/cli")}
          lead="Three commands run today."
          link="Read the CLI reference"
          title={
            <>
              What works,
              <br />
              and what doesn&apos;t yet
            </>
          }
        >
          They verify, run and trace one leaf. Whole programs come next.
        </Head>
        <div className="mt-12 grid gap-5 sm:mt-16 lg:grid-cols-2">
          <div className="rounded-xl border border-gray-alpha-400 bg-background-100 p-5 sm:p-6">
            <h3 className="text-gray-900 text-sm">In the tree</h3>
            <ul className="mt-6 space-y-6">
              {runsToday.map(([name, about]) => (
                <li key={name}>
                  <p className="font-mono text-gray-1000 text-sm">{name}</p>
                  <p className="mt-1 text-pretty text-gray-900 text-sm leading-5">
                    {about}
                  </p>
                </li>
              ))}
            </ul>
          </div>
          <div className="rounded-xl border border-gray-alpha-400 border-dashed p-5 sm:p-6">
            <h3 className="text-gray-900 text-sm">Not yet</h3>
            <ul className="mt-6 space-y-6">
              {notYet.map(([name, about]) => (
                <li key={name}>
                  <p className="font-mono text-gray-1000 text-sm">{name}</p>
                  <p className="mt-1 text-pretty text-gray-900 text-sm leading-5">
                    {about}
                  </p>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      <section className="flex flex-col items-center py-24 text-center sm:py-40">
        <h2 className={h2}>Run the verifier yourself</h2>
        <div className="mt-8 flex max-w-full flex-wrap items-center justify-center gap-3">
          <Command>{clone}</Command>
          <Link
            className={pill}
            href={path("/docs/getting-started")}
            prefetch={true}
          >
            Get started
          </Link>
        </div>
      </section>
    </div>
  );
};

export default HomePage;
