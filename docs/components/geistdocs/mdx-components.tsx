import { CodeBlock } from "@vercel/geistdocs/components/code-block";
import { createMdxComponents } from "@vercel/geistdocs/mdx";
import type { MDXComponents } from "mdx/types";
import Markdown from "react-markdown";
import { CopyIntent } from "@/components/docs/copy-intent";
import { Figure } from "@/components/docs/figure";
import { Num } from "@/components/docs/num";
import { Kv, SpecCard } from "@/components/docs/spec-card";
import { SpecMeta } from "@/components/docs/spec-meta";

export const getMDXComponents = (components?: MDXComponents): MDXComponents =>
  createMdxComponents({
    pre: ({
      children,
      title,
      "data-markdown": source,
      ...props
    }: React.ComponentProps<"pre"> & { "data-markdown"?: string }) => {
      if (title !== "intent.md" || !source) {
        return (
          <CodeBlock {...props} title={title}>
            {children}
          </CodeBlock>
        );
      }
      return (
        <figure className="intent-document">
          <figcaption>
            {title}
            <CopyIntent source={source} />
          </figcaption>
          <div>
            <Markdown components={{ h1: ({ children }) => <h3>{children}</h3> }}>
              {source}
            </Markdown>
          </div>
        </figure>
      );
    },
    Figure,
    Kv,
    Num,
    SpecCard,
    SpecMeta,
    ...components,
  });
