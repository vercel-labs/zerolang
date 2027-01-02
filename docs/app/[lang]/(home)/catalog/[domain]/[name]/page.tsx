import Link from "next/link";
import { notFound } from "next/navigation";
import Markdown from "react-markdown";
import { catalogRoutes, getRoutine } from "@/lib/catalog";
import { getLocalizedPath } from "@/lib/geistdocs/public-path";
import { Contract } from "../../contract";
import c from "../../catalog.module.css";

type Props = PageProps<"/[lang]/catalog/[domain]/[name]">;

export function generateStaticParams() {
  return Array.from(catalogRoutes().keys(), (path) => {
    const [domain, name] = path.split("/");
    return { domain, name };
  });
}

export async function generateMetadata({ params }: Props) {
  const { lang, domain, name } = await params;
  const path = `${domain}/${name}`;
  const routine = getRoutine(path);
  if (!routine) notFound();
  return {
    title: `${path} | zerolang`,
    description: routine.summary,
    alternates: { canonical: getLocalizedPath(lang, `/catalog/${path}`) },
  };
}

export default async function RoutinePage({ params }: Props) {
  const { lang, domain, name } = await params;
  const detail = getRoutine(`${domain}/${name}`);
  if (!detail) notFound();
  const { description, notes, ...routine } = detail;
  const href = getLocalizedPath(lang, "/catalog");
  const source = `https://github.com/vercel-labs/zerolang/tree/main/catalog/${routine.id}@${routine.version}`;
  return (
    <article className={c.page}>
      <nav className={c.crumbs} aria-label="Breadcrumb">
        <Link href={href}>Catalog</Link> /{" "}
        <Link href={`${href}?domain=${domain}`}>{domain}</Link> /{" "}
        <span>v{routine.version}</span>
        <a href={source}>Source ↗</a>
      </nav>
      <h1 className={c.name}>{routine.name}</h1>
      <div className={c.intent}>
        <Markdown
          allowedElements={["p", "em", "strong", "code"]}
          unwrapDisallowed
        >
          {description}
        </Markdown>
      </div>
      {notes && (
        <details className={c.notes}>
          <summary>More from intent.md</summary>
          <Markdown disallowedElements={["img", "a"]} unwrapDisallowed>
            {notes}
          </Markdown>
        </details>
      )}
      <Contract routine={routine} source={source} />
    </article>
  );
}
