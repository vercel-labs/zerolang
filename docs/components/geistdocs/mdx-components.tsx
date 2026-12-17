import { createMdxComponents } from "@vercel/geistdocs/mdx";
import type { MDXComponents } from "mdx/types";
import { Figure } from "@/components/docs/figure";
import { Num } from "@/components/docs/num";
import { Kv, SpecCard } from "@/components/docs/spec-card";
import { SpecMeta } from "@/components/docs/spec-meta";

export const getMDXComponents = (components?: MDXComponents): MDXComponents =>
  createMdxComponents({
    Figure,
    Kv,
    Num,
    SpecCard,
    SpecMeta,
    ...components,
  });
