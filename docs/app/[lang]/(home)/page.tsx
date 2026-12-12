import {
  CommandPromptContent,
  CommandPromptCopy,
  CommandPromptPrefix,
  CommandPromptRoot,
  CommandPromptSurface,
  CommandPromptViewport,
} from "@vercel/geistdocs/components/command-prompt";
import { CodeBlock } from "@vercel/geistdocs/components/code-block";
import type { Metadata } from "next";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Hero } from "./components/hero";

const title = "zerolang";
const description =
  "zerolang is a development system for programs written directly as hex machine code. An author, usually a model, writes the bytes. The artifact contract defines a verifier that checks the whole image and runs it in an isolated guest before a change is accepted. There is no source language, no compiler, no assembler, and no linker.";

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

const facts = [
  { label: "Release", value: "0.10.0" },
  { label: "Install", value: "from source" },
  { label: "Target", value: "linux-x86_64" },
  { label: "Image", value: "static PIE ELF64" },
  { label: "Leaf ABI", value: "zerolang-leaf-v1" },
  { label: "Contract", value: "v1" },
];

const projectLayout = `project/
  app                the program: one static ELF64 executable
  intent.md          behavior, non-goals, resource limits, ambiguity rulings
  tests/public.json  literal input and output bytes for the author to see
  receipt.json       the verifier's authenticated record of the accepted image
  revisions/         immutable prior images, published through one pointer`;

const leafAbi = `rdi = const uint8_t *buf    input bytes, read-only, 0 <= rsi <= 4096
rsi = uint64_t     len
rax = int64_t      result, printed in decimal by the envelope`;

const leafSum = `0000: 31 c0          ; xor eax, eax
0002: 31 c9          ; xor ecx, ecx
0004: 48 39 f1       ; cmp rcx, rsi
0007: 73 0b          ; jae 0014 (done)
0009: 0f b6 14 0f    ; movzx edx, byte [rdi+rcx]
000d: 01 d0          ; add eax, edx
000f: 48 ff c1       ; inc rcx
0012: eb f0          ; jmp 0004 (loop)
0014: c3             ; ret`;

const receipt = `{
  "app_digest":      "sha256:9f2c...",
  "intent_digest":   "sha256:41b7...",
  "tests_digest":    "sha256:7d50...",
  "parent_digest":   null,
  "verifier":        "zerolang 0.10.0, policy v1",
  "target":          "linux-x86_64",
  "abi":             "zerolang-leaf-v1",
  "envelope_digest": "sha256:c07f...",
  "results":         { "public": "6/6", "hidden": "pass" },
  "ranges": [
    {
      "range_id":  "leaf_sum",
      "file_offset": 4096,
      "image_relative_va": 4096,
      "capacity":  128,
      "used_length": 21,
      "digest":    "sha256:3ae1...",
      "allowed_edges": [0]
    }
  ]
}`;

const nextPages = [
  {
    href: "/docs/install",
    title: "Build from source",
    description: "Clone the repository, build the evaluator with pnpm, and check the version.",
  },
  {
    href: "/docs/getting-started",
    title: "Get started",
    description: "Create a project, read a range, and make a first verified edit.",
  },
  {
    href: "/docs/program-format",
    title: "Program format",
    description: "The project directory, the envelope, the leaf ABI, and the receipt.",
  },
  {
    href: "/docs/examples",
    title: "Examples",
    description: "Two complete leaves with their hex, tests, and observed output.",
  },
];

const HomePage = async ({ params }: PageProps<"/[lang]">) => {
  const { lang } = await params;
  const path = (href: string) => getLocalizedPath(lang, href);

  return (
    <div className="mx-auto w-full max-w-[1448px] px-4 sm:px-6">
      <Hero badge="Version 0.10.0" description={description} title={title}>
        <CommandPromptRoot defaultValue="clone">
          <CommandPromptSurface>
            <CommandPromptPrefix>$</CommandPromptPrefix>
            <CommandPromptViewport>
              <CommandPromptContent
                copyValue="git clone https://github.com/vercel-labs/zerolang"
                value="clone"
              >
                git clone https://github.com/vercel-labs/zerolang
              </CommandPromptContent>
            </CommandPromptViewport>
            <CommandPromptCopy />
          </CommandPromptSurface>
        </CommandPromptRoot>
      </Hero>

      <section className="mx-auto mt-4 max-w-5xl">
        <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-gray-400 sm:grid-cols-3 lg:grid-cols-6">
          {facts.map((fact) => (
            <div className="bg-background-100 px-4 py-3" key={fact.label}>
              <dt className="text-gray-700 text-xs uppercase tracking-wide">
                {fact.label}
              </dt>
              <dd className="mt-1 font-mono text-gray-1000 text-sm">
                {fact.value}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="mx-auto mt-20 max-w-3xl">
        <h2 className="font-[450]! text-3xl tracking-tight">The premise</h2>
        <p className="mt-4 text-gray-900 leading-relaxed">
          zerolang assumes that an agent reads and writes all of a program&apos;s
          code. Nothing in a program is a hand-written body that sits next to
          generated code: the whole program is the agent&apos;s artifact. Inlining,
          specialization, and layout are therefore edits to the whole program, and
          the verifier checks them like any other edit.
        </p>
      </section>

      <section className="mx-auto mt-20 max-w-3xl">
        <h2 className="font-[450]! text-3xl tracking-tight">
          What a program is
        </h2>
        <p className="mt-4 text-gray-900 leading-relaxed">
          A program is one executable file named <code>app</code>, plus a project
          directory that records the intent, the public test cases, and the
          verifier&apos;s record of what it accepted. The executable is the
          program. Nothing is translated before it runs.
        </p>
        <CodeBlock title="Project layout on disk">
          <pre>
            <code>{projectLayout}</code>
          </pre>
        </CodeBlock>
        <p className="text-gray-900 leading-relaxed">
          Code is written into named byte ranges inside a pinned executable
          envelope. Each range has a fixed entry address and a fixed capacity, so
          an edit replaces bytes in place and moves nothing else in the program.
          A v1 leaf is at most 128 bytes of scalar or single-bounded-loop logic,
          and receives its input through two registers:
        </p>
        <CodeBlock title="Leaf ABI">
          <pre>
            <code>{leafAbi}</code>
          </pre>
        </CodeBlock>
      </section>

      <section className="mx-auto mt-20 max-w-3xl">
        <h2 className="font-[450]! text-3xl tracking-tight">
          A leaf that sums the bytes on stdin
        </h2>
        <p className="mt-4 text-gray-900 leading-relaxed">
          This range is 21 bytes. It adds each input byte into a 64-bit
          accumulator and returns the total, which the envelope prints in decimal.
          The comments are a read-only lens: the verifier parses only the hex bytes
          and discards everything after <code>;</code>.
        </p>
        <CodeBlock title="leaf_sum, 21 bytes in a 128-byte range">
          <pre>
            <code>{leafSum}</code>
          </pre>
        </CodeBlock>
        <p className="text-gray-900 leading-relaxed">
          The loop has one checked bound (<code>{"rcx < len"}</code>) and
          monotone progress on the back edge (<code>inc rcx</code>), which is the
          only loop shape v1 accepts. The range contains no <code>syscall</code>,
          no indirect branch, and no instruction outside the scalar allowlist.
        </p>
        <p className="text-gray-900 leading-relaxed">
          A static pass is not enough. The contract also requires the image to run
          in a disposable guest against the public cases and the evaluator&apos;s
          hidden vectors. An accepted image becomes an immutable revision with a
          fresh <code>receipt.json</code>:
        </p>
        <CodeBlock title="receipt.json (excerpt, digests abbreviated)">
          <pre>
            <code>{receipt}</code>
          </pre>
        </CodeBlock>
      </section>

      <section className="mx-auto mt-20 max-w-3xl">
        <h2 className="font-[450]! text-3xl tracking-tight">Two operations</h2>
        <p className="mt-4 text-gray-900 leading-relaxed">
          The contract defines the two operations a client uses, each with a{" "}
          <code>--json</code> payload. <code>observe</code> is read-only.{" "}
          <code>edit</code> is the only write path, and it takes exactly one shape.
        </p>
        <div className="mt-6 overflow-x-auto rounded-lg border">
          <table className="w-full text-left text-sm">
            <thead className="bg-background-100">
              <tr>
                <th className="px-4 py-3 font-medium">Operation</th>
                <th className="px-4 py-3 font-medium">Input</th>
                <th className="px-4 py-3 font-medium">Effect</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-t">
                <td className="px-4 py-3 align-top font-mono">observe</td>
                <td className="px-4 py-3 align-top">range id, byte budget</td>
                <td className="px-4 py-3 align-top">
                  Range bytes, digest, capacity, decoded instruction boundaries,
                  register facts, allowed branch targets, and the current receipt.
                </td>
              </tr>
              <tr className="border-t">
                <td className="px-4 py-3 align-top font-mono">edit</td>
                <td className="px-4 py-3 align-top">
                  <code>base_digest</code>, <code>range_id</code>,{" "}
                  <code>offset</code>, <code>expected_hex</code>,{" "}
                  <code>new_hex</code>
                </td>
                <td className="px-4 py-3 align-top">
                  One equal-length byte replacement, verified in full, then
                  published as a new revision or refused without side effects.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p className="mt-4 text-gray-900 leading-relaxed">
          The contract binds an edit to a base digest that must match the current
          revision, requires the expected old bytes, and forbids growth past the
          range capacity. Every byte outside the declared span
          must stay identical. A stale base fails and changes nothing. Branch
          displacements are supplied by the author; the verifier never relaxes a
          branch, relocates code, or rewrites an edge.
        </p>
      </section>

      <section className="mx-auto mt-20 max-w-3xl">
        <h2 className="font-[450]! text-3xl tracking-tight">
          What this tree contains
        </h2>
        <p className="mt-4 text-gray-900 leading-relaxed">
          The v1 artifact contract and the evaluator. The evaluator reports its
          version and usage, and it builds identically under Node and with{" "}
          <code>scriptc --strict</code>. The decoders, the leaf verifier, the
          isolated host runner, and the benchmark harness are not in this tree.
        </p>
        <ul className="mt-8 grid gap-4 sm:grid-cols-2">
          {nextPages.map((page) => (
            <li
              className="rounded-lg border bg-background-100 p-5"
              key={page.href}
            >
              <a
                className="font-medium underline-offset-4 hover:underline"
                href={path(page.href)}
              >
                {page.title}
              </a>
              <p className="mt-2 text-gray-900 text-sm">{page.description}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};

export default HomePage;
