import type { Metadata } from "next";
import Link from "next/link";
import { getCatalogStats } from "@/lib/catalog";
import {
  CATALOG_ARCH_LABELS,
  formatByteRange,
  formatSideEffect,
} from "@/lib/catalog-types";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { versionedOgImage } from "@/lib/og-version";
import { IntentFile, Note } from "./components/annotations";
import { Review } from "./components/review";
import { Hero, InstallCommand } from "./components/hero";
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
  const catalog = getCatalogStats();
  const remainingDomains = Math.max(
    0,
    catalog.totalDomains - catalog.topDomains.length,
  );

  return (
    <>
      <Hero />
      <div className={`${s.wrap} ${s.process}`}>
        <div>
          <h2>You shape the design.</h2>
          <p>
            Decide what belongs in <code>intent.md</code>. Your agent writes the
            instructions that make it work.
          </p>
        </div>
        <div>
          <h2>zerolang checks the code.</h2>
          <p>
            It checks where instructions can jump and what memory they can
            touch. You can also ask for proofs.
          </p>
        </div>
        <div>
          <h2>You judge the experience.</h2>
          <p>
            Watch the waves. If you can spot the loop, tell your agent where the
            illusion breaks.
          </p>
        </div>
      </div>
      <Review />
      <section className={`${s.wrap} ${s.grid} ${s.proofs}`} id="proofs">
        <div className={s.copy}>
          <h2>What a proof checks.</h2>
          <p>
            A test checks an example. A proof shows that a rule holds for every
            input it allows.
          </p>
          <p>
            In UTF-8, the “é” in “café” takes two bytes. If you cut the text
            between them, you break the letter.
          </p>
          <p>
            For a cut inside the text, the routine looks at the next byte. The
            proof covers all 256 values. It shows that the code rejects the cut
            for all 64 continuation bytes and allows it for the other 192.
          </p>
          <p className={s.limit}>
            Proofs are experimental. This one checks where a character can
            start. It doesn’t check whether the whole string is valid UTF-8.
          </p>
          <Link className={s.textLink} href={path("/docs/prove")}>
            See how proofs work →
          </Link>
        </div>
        <figure className={s.chart}>
          <figcaption>
            <code>utf8 / is_boundary</code>
            <Note name="all" />
          </figcaption>
          <div className={s.matrix} aria-hidden="true">
            {Array.from({ length: 256 }, (_, byte) => {
              // UTF-8 continuation bytes have the two high bits 10.
              const continues = (byte & 0xc0) === 0x80;
              return (
                <span
                  key={byte}
                  className={continues ? s.continues : undefined}
                >
                  {continues
                    ? "×"
                    : byte >= 33 && byte <= 126
                      ? String.fromCharCode(byte)
                      : ""}
                </span>
              );
            })}
          </div>
          <div className={s.legend}>
            <span>Cut rejected</span>
            <span>Cut allowed</span>
          </div>
        </figure>
      </section>
      <section className={`${s.wrap} ${s.grid} ${s.catalog}`} id="catalog">
        <div className={s.catalogCopy}>
          <h2>Reuse verified machine code.</h2>
          <p>
            When a routine's contract fits <code>intent.md</code>, your agent
            places its machine code bytes unchanged instead of writing them from
            scratch. Every bundle is sealed by SHA-256 digests and verified
            against its ABI, memory bounds, and termination rules.
          </p>
          <p>
            Call sites check the callee contract without re-analyzing the
            routine body. The catalog holds{" "}
            {catalog.totalRoutines.toLocaleString("en-US")} routines across{" "}
            {catalog.totalDomains} domains for x86-64, AArch64, and WebAssembly.
          </p>
          <Link className={s.textLink} href={path("/catalog")}>
            Browse all {catalog.totalRoutines.toLocaleString("en-US")} routines
            {" "}→
          </Link>
        </div>
        <div className={s.catalogPanel}>
          <div className={s.catalogStats}>
            <div>
              <strong>{catalog.totalRoutines.toLocaleString("en-US")}</strong>
              <span>Verified routines</span>
            </div>
            <div>
              <strong>{catalog.totalDomains.toLocaleString("en-US")}</strong>
              <span>Domains</span>
            </div>
            <div>
              <strong>{catalog.totalBuilds.toLocaleString("en-US")}</strong>
              <span>Target builds</span>
            </div>
          </div>
          <div className={s.catalogDomains}>
            <div className={s.catalogLabel}>Top domains</div>
            <div className={s.domainChips}>
              {catalog.topDomains.map((item) => (
                <Link
                  key={item.domain}
                  className={s.domainChip}
                  href={path(`/catalog?domain=${encodeURIComponent(item.domain)}`)}
                >
                  <span>{item.domain}</span>
                  <small>{item.count}</small>
                </Link>
              ))}
              {remainingDomains > 0 ? (
                <Link className={s.domainMore} href={path("/catalog")}>
                  +{remainingDomains} more
                </Link>
              ) : null}
            </div>
          </div>
          <div className={s.catalogSample}>
            <div className={s.catalogLabel}>Sample verified bundles</div>
            <ul>
              {catalog.featured.map((routine) => (
                <li key={routine.id}>
                  <Link
                    className={s.sampleRow}
                    href={path(`/catalog?q=${encodeURIComponent(routine.id)}`)}
                  >
                    <code className={s.sampleId}>{routine.id}</code>
                    <span className={s.sampleMeta}>
                      <span>
                        {routine.arches
                          .map((a) => CATALOG_ARCH_LABELS[a.arch])
                          .join(" · ")}
                      </span>
                      {routine.arches[0]?.sideEffect ? (
                        <span>
                          · {formatSideEffect(routine.arches[0].sideEffect)}
                        </span>
                      ) : null}
                      <span>· {formatByteRange(routine.arches)}</span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>
      <section className={`${s.wrap} ${s.grid} ${s.start}`}>
        <h2>Get started with zerolang.</h2>
        <ol className={s.steps}>
          <li>
            <h3>Install zerolang.</h3>
            <InstallCommand />
          </li>
          <li>
            <h3>Ask your agent for a program.</h3>
            <p>
              Describe what you want in plain English. Your agent records it in{" "}
              <code>intent.md</code> and writes the machine code.
            </p>
          </li>
          <li>
            <h3>zerolang checks it and runs it.</h3>
            <p>Compare the result with what you asked for.</p>
          </li>
        </ol>
        <div className={s.sample}>
          <IntentFile />
          <div className={s.intent}>
            <h3>Number sequence</h3>
            <p>
              Print <code>1</code> through <code>5</code> on one line. Separate
              the numbers with a comma and a space.
            </p>
          </div>
          <div className={s.result}>
            <p>
              Output from{" "}
              <a href="https://github.com/vercel-labs/zerolang/tree/main/examples/seq">
                <code>seq -s ', ' 1 5</code> ↗
              </a>
            </p>
            <pre>1, 2, 3, 4, 5</pre>
          </div>
        </div>
        <div className={s.actions}>
          <Link className={s.primary} href={path("/docs/getting-started")}>
            Get started
          </Link>
          <Link className={s.secondary} href={path("/docs")}>
            Read the docs
          </Link>
        </div>
      </section>
    </>
  );
}
