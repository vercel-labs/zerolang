import type { Metadata } from "next";
import Link from "next/link";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { versionedOgImage } from "@/lib/og-version";
import { Hero } from "./components/hero";
import s from "./home.module.css";

const title = "zerolang";
const description =
  "Write the intent in plain English, and let agents write the machine code. See how zerolang checks it and how to review the result.";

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

export default async function HomePage({ params }: PageProps<"/[lang]">) {
  const { lang } = await params;
  const path = (href: string) => getLocalizedPath(lang, href);

  const actions = (
    <div className={s.actions}>
      <Link className={s.primary} href={path("/docs/getting-started")}>
        Get started
      </Link>
      <Link className={s.secondary} href={path("/docs")}>
        Read the docs
      </Link>
    </div>
  );
  return (
    <>
      <Hero>{actions}</Hero>
      <section className={`${s.section} ${s.grid}`} id="review">
        <div className={s.copy}>
          <h2>Review the intent first.</h2>
          <p>
            Read what changed in <code>intent.md</code>. Then try the app and
            watch for a jump when the waves start over.
          </p>
          <a href="https://github.com/vercel-labs/zerolang/tree/main/examples/ocean-wasm">
            Explore ocean-wasm ↗
          </a>
        </div>
        <figure className={s.review}>
          <figcaption>
            <code>ocean-wasm/intent.md</code>Example change
          </figcaption>
          <div className={s.diff}>
            <del>The waves repeat.</del>
            <ins>The waves loop every 10 seconds with no visible jump.</ins>
          </div>
          <p>
            Compare the wave data at 0 and 10 seconds. It should match exactly.
          </p>
          <details>
            <summary>View machine code</summary>
            <code>
              step_frame · 0x1524
              <br />
              20 02 41 90 ce 00 6f 22 04
            </code>
          </details>
        </figure>
      </section>
      <section className={s.section}>
        <div className={s.grid}>
          <div className={s.copy}>
            <h2>What a proof covers.</h2>
            <p>
              A test checks specific inputs. A proof checks one promise for
              every input the rule allows.
            </p>
            <p>
              Proofs in zerolang are experimental. They apply to individual
              routines, not the whole app.
            </p>
            <Link href={path("/docs/prove")}>Read about proofs</Link>
          </div>
          <div className={s.proof}>
            <h3>A connection deadline</h3>
            <p>
              In the pingpong server, the proof shows that the timeout check
              marks an active connection as expired at or after its deadline,
              never before.
            </p>
            <details>
              <summary>See what the proof checks</summary>
              <p>
                The rule covers every pair of 64-bit clock and deadline values.
                A zero deadline means the slot is inactive. The proof doesn’t
                cover the server’s event loop.
              </p>
              <a href="https://github.com/vercel-labs/zerolang/blob/main/examples/pingpong/specs/check_timeout.spec.json">
                View the rule for <code>check_timeout</code> ↗
              </a>
            </details>
          </div>
        </div>
      </section>
      <section className={`${s.section} ${s.grid}`}>
        <h2>Write your first program.</h2>
        {actions}
      </section>
    </>
  );
}
