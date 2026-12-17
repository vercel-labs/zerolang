import type { ReactNode } from "react";

interface FigureProps {
  caption: string;
  children: ReactNode;
  id?: string;
}

export const Figure = ({ id, caption, children }: FigureProps) => (
  <figure
    className="not-prose my-6 overflow-x-auto rounded-lg border border-gray-alpha-400 bg-background-100 p-4"
    id={id}
  >
    <div className="flex justify-center">{children}</div>
    <figcaption className="mt-3 text-center text-gray-900 text-xs leading-5">
      {caption}
    </figcaption>
  </figure>
);
