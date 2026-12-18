import { GeistSerif } from "geist/font/serif";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { versionedOgImage } from "@/lib/og-version";
import { HeroFigure } from "./components/hero-figure";
import { SizeFigure, VerifierFigure, FaultFigure } from "./components/figures";

const title = "zerolang";
const description =
  "The toolchain for agent-written machine code. Programs are x86-64 or WebAssembly machine code written directly as hex bytes, with no source language, compiler, assembler, or linker, and a static verifier checks individual routines.";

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
      images: [
        {
          url: versionedOgImage("/og", title),
          width: 1200,
          height: 630,
          alt: title,
        },
      ],
    },
  };
};

const serif = "font-(family-name:--font-geist-serif) font-normal";
const h2 = `text-balance text-[40px] leading-[1.03] tracking-[-0.05em] sm:text-[68px] ${serif}`;
const statement =
  "text-balance text-lg leading-7 font-[450] tracking-[-0.02em] text-gray-900 sm:text-xl sm:leading-8";
const pill =
  "flex h-10 items-center rounded-full border border-gray-alpha-400 px-5 text-sm font-medium transition-colors hover:bg-gray-alpha-200 sm:text-base";

const repository = "https://github.com/vercel-labs/zerolang";

const capabilities = [
  {
    area: "Static verifier",
    commands: "zero verify-leaf",
    state: "Runs",
    detail:
      "Two independent in-process x86-64 decoders separated from the frozen 20-class scalar allowlist (with named opcode refusals), reducible CFG analysis, 5-condition loop proofs (count-up, pointer-walk countdown, and count-down-to-zero loops), direct call contracts (--calls), and hex source-line mapping (--file).",
  },
  {
    area: "Isolated guest runner",
    commands: "run-leaf, trace-leaf, run-elf",
    state: "Runs (Linux x86_64)",
    detail:
      "Executes verified leaves and static ELF64 binaries inside Linux namespaces, Landlock, seccomp-bpf, and ptrace host supervision with up to four hardware breakpoint and watchpoint slots (--break-offset, --watch-addr), per-instruction register traces, --predict diffs, fault classes, and 64-byte stack dumps.",
  },
  {
    area: "Profiling",
    commands: "zero profile",
    state: "Runs",
    detail:
      "Maps recorded perf script samples to hex lines, labels, and author comments, with --load-va for a recording made at another address and --top for the number of hot lines. Samples outside the bytes are counted as unmapped.",
  },
  {
    area: "Project store & receipts",
    commands: "create, observe, edit, test, revisions, receipt, rollback",
    state: "Runs",
    detail:
      "Publishes immutable revisions with external-key HMAC receipts, enforces 0xCC trap padding across all ranges, runs public test cases before acceptance, and refuses symbolic links.",
  },
  {
    area: "Routine catalog",
    commands: "zero catalog validate",
    state: "33 bundles (@0.0.0)",
    detail:
      "Ships 17 core, 3 arena, and 13 sys bundles totaling 1,633 code bytes and 245 public cases, sealed by SHA-256 manifests and machine-checked contracts. 8 of 33 pass default zerolang-leaf-v1.",
  },
  {
    area: "Prebuilt releases",
    commands: "install.sh / GitHub Releases",
    state: "7 platforms",
    detail:
      "Publishes checksum-verified zero binaries for Linux x64/arm64 (glibc and musl), macOS arm64/x64, and Windows x64, plus the static guest-exec-linux-x64 helper.",
  },
  {
    area: "Pinned envelope & whole-program verifier",
    commands: "—",
    state: "Not implemented",
    detail:
      "Project app files hold raw range bytes (envelope_digest: none:unpinned). run-elf reports verified: false because whole-program static verification and project-level catalog embedding are not implemented.",
  },
] as const;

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
  <div className="mx-auto max-w-[1240px] pb-4">
    <h2 className={h2}>{title}</h2>
    <div className="mt-6 max-w-[780px]">
      <p className={statement}>
        <span className="text-gray-1000">{lead}</span> {children}
      </p>
      <Link
        className="mt-4 inline-block font-medium text-sm underline-offset-4 hover:underline"
        href={href}
        prefetch={true}
      >
        {link}
      </Link>
    </div>
  </div>
);

const HomePage = async ({ params }: PageProps<"/[lang]">) => {
  const { lang } = await params;
  const path = (href: string) => getLocalizedPath(lang, href);

  return (
    <div
      className={`mx-auto mt-(--fd-nav-height) w-full px-6 ${GeistSerif.variable}`}
    >
      <section className={`pt-14 pb-20 sm:pt-24`}>
        <div className="mx-auto flex max-w-[1050px] flex-col items-center text-center">
          <h1
            className={`text-balance text-[clamp(36px,6.4vw,72px)]! leading-none! tracking-[-0.035em]! ${serif}`}
          >
            The toolchain for{" "}
            <span className="whitespace-nowrap">agent-written</span>{" "}
            <span className="whitespace-nowrap">machine code</span>
          </h1>
          <p className="mt-5 max-w-[740px] text-pretty text-gray-900 text-lg leading-7 sm:text-xl sm:leading-8">
            Write x86-64 or WebAssembly machine code directly as hex bytes. Check
            a routine with two independent decoders and a static verifier. Run it
            in an isolated Linux guest.
          </p>
          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <Link
              className={`${pill} border-transparent! bg-gray-1000 text-background-100 hover:bg-gray-900!`}
              href={path("/docs")}
              prefetch={true}
            >
              Read the docs
            </Link>
            <Link className={pill} href={path("/docs/install")} prefetch={true}>
              Install zero
            </Link>
            <a className={pill} href={repository}>
              View source
            </a>
          </div>
        </div>

        <figure className="mx-auto mt-14 max-w-[1050px]">
          <HeroFigure />
        </figure>
      </section>

      <section className="py-18 sm:py-24">
        <Head
          href={path("/docs/program-format")}
          lead="The 25 bytes of leaf_sum encode 10 instructions."
          link="Read the program format"
          title="Anatomy of a 25-byte program"
        >
          The routine returns zero for empty input. Otherwise it reads one byte
          at a time, adds it to the sum, and stops when the index reaches the
          input length.
        </Head>

        <figure className="-mx-6 mt-14">
          <VerifierFigure>
            <Head
              href={path("/docs/cli")}
              lead="The verifier accepted leaf_sum and rejected three other routines."
              link="Read the CLI reference"
              title="Dual-decoder verification"
            >
              Both decoders agreed on all 10 instructions in{" "}
              <code>leaf_sum</code>. The other routines failed the loop, opcode,
              and memory checks. Each refusal returned exit code 1.
            </Head>
          </VerifierFigure>
        </figure>
      </section>

      <section className="py-18 sm:py-24">
        <Head
          href={path("/docs/catalog")}
          lead="The hand-written sum_bytes executable is 254 bytes."
          link="Browse the 33-routine catalog"
          title="Measured artifact size"
        >
          We measured ELF64 file sizes on Linux <code>x86_64</code>. Each
          program reads bytes from <code>stdin</code> and prints their unsigned
          sum in decimal. File sizes exclude shared libraries.
        </Head>

        <figure className="-mx-6 mt-14">
          <SizeFigure />
        </figure>
      </section>

      <section className="py-18 sm:py-24">
        <Head
          href={path("/docs/getting-started")}
          lead="When a candidate faults, guest-exec points directly at the hex line."
          link="Walk through the quickstart"
          title="Isolated execution and crash triage"
        >
          <code>guest-exec</code> maps code, read-only input, and stack behind{" "}
          <code>PROT_NONE</code> guard pages. Passing <code>--source</code> maps
          any faulting instruction pointer back to its file, line, label, and
          author comment without decoding.
        </Head>

        <figure className="-mx-6 mt-14">
          <FaultFigure />
        </figure>
      </section>

      <section className="py-18 sm:py-24">
        <Head
          href={path("/docs")}
          lead="Measured status of the current repository."
          link="Read the overview"
          title="What runs today"
        >
          Every command, bundle count, and platform below matches the current
          tree. Capabilities not yet implemented are listed plainly.
        </Head>
        <div className="mx-auto mt-10 max-w-[1120px] ">
          <table className="w-full border-collapse text-left text-sm max-md:block max-md:[&_thead]:hidden max-md:[&_tbody]:block max-md:[&_tr]:block max-md:[&_tr]:py-4 max-md:[&_td]:block max-md:[&_td]:whitespace-normal max-md:[&_td]:px-0 max-md:[&_td]:py-1">
            <thead>
              <tr className="text-xs">
                <th className="px-4 py-3 font-medium text-gray-1000">
                  Subsystem
                </th>
                <th className="px-4 py-3 font-medium text-gray-1000">
                  Entry Point
                </th>
                <th className="px-4 py-3 font-medium text-gray-1000">Status</th>
                <th className="px-4 py-3 font-medium text-gray-1000">
                  Current Behavior
                </th>
              </tr>
            </thead>
            <tbody className="">
              {capabilities.map((row) => (
                <tr key={row.area}>
                  <td className="whitespace-nowrap px-4 py-3 align-top font-medium text-gray-1000">
                    {row.area}
                  </td>
                  <td className="px-4 py-3 align-top font-mono text-gray-1000 text-xs">
                    {row.commands}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 align-top font-mono text-xs">
                    <span
                      className={
                        row.state === "Not implemented"
                          ? "text-amber-900"
                          : "text-gray-1000"
                      }
                    >
                      {row.state}
                    </span>
                  </td>
                  <td className="px-4 py-3 align-top text-gray-900 leading-6">
                    {row.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* CTA */}
      <section className="flex flex-col items-center py-18 text-center sm:py-24">
        <h2 className={h2}>Install zero and verify your first leaf</h2>
        <p className="mt-3 max-w-[560px] text-base text-gray-900">
          Download a checksum-verified release binary or build <code>zero</code>{" "}
          and <code>guest-exec</code> from source, then run the 10-step
          quickstart.
        </p>
        <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
          <Link
            className={`${pill} border-transparent! bg-gray-1000 text-background-100 hover:bg-gray-900!`}
            href={path("/docs/getting-started")}
            prefetch={true}
          >
            Quickstart
          </Link>
          <Link className={pill} href={path("/docs/catalog")} prefetch={true}>
            Browse catalog
          </Link>
          <a className={pill} href={repository}>
            View source
          </a>
        </div>
      </section>
    </div>
  );
};

export default HomePage;
