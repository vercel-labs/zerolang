import { Navbar } from "@vercel/geistdocs/navbar";
import { GeistSerif } from "geist/font/serif";
import { GeistMono } from "geist/font/mono";
import Link from "next/link";
import { config } from "@/lib/geistdocs/config";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { getRootLang } from "@/lib/geistdocs/root-params";
import s from "./home.module.css";

export default async function Layout({ children }: LayoutProps<"/[lang]">) {
  const lang = await getRootLang();
  return (
    <>
      <a className={s.skip} href="#main">
        Skip to content
      </a>
      <Navbar config={config} />
      <div className={`${GeistSerif.variable} ${GeistMono.variable} ${s.home}`}>
        <main id="main">{children}</main>
        <footer className={s.wrap}>
          <span className={s.logo} role="img" aria-label="Vercel" />
          <Link href={getLocalizedPath(lang, "/docs")}>Docs</Link>
          <Link href={getLocalizedPath(lang, "/catalog")}>Catalog</Link>
          <a href="https://github.com/vercel-labs/zerolang">GitHub ↗</a>
        </footer>
      </div>
    </>
  );
}
