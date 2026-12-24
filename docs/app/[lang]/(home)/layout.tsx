import { GeistSerif } from "geist/font/serif";
import { GeistMono } from "geist/font/mono";
import Link from "next/link";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { getRootLang } from "@/lib/geistdocs/root-params";
import s from "./home.module.css";

export default async function Layout({ children }: LayoutProps<"/[lang]">) {
  const lang = await getRootLang();
  return (
    <div className={`${GeistSerif.variable} ${GeistMono.variable} ${s.home}`}>
      <a className={s.skip} href="#main">
        Skip to content
      </a>
      <header>
        <nav className={s.wrap} aria-label="Main">
          <Link className={s.brand} href={getLocalizedPath(lang, "/")}>
            <span className={s.wordmark} role="img" aria-label="Vercel Labs" />
            <span aria-hidden="true">/</span> zerolang
          </Link>
          <Link href={getLocalizedPath(lang, "/docs")}>Docs</Link>
          <a href="https://github.com/vercel-labs/zerolang">GitHub ↗</a>
          <Link
            className={s.primary}
            href={getLocalizedPath(lang, "/docs/getting-started")}
          >
            Get started
          </Link>
        </nav>
      </header>
      <main id="main">{children}</main>
      <footer className={s.wrap}>
        <span className={s.logo} role="img" aria-label="Vercel" />
        <Link href={getLocalizedPath(lang, "/docs")}>Docs</Link>
        <a href="https://github.com/vercel-labs/zerolang">GitHub ↗</a>
      </footer>
    </div>
  );
}
