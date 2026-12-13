import type { ReactNode } from "react";

/** A square-cornered panel: a label bar over its body. */
export const Panel = ({
  title,
  note,
  className,
  children,
}: {
  title: string;
  note?: string;
  className?: string;
  children: ReactNode;
}) => (
  <div
    className={`border border-gray-alpha-400 bg-background-100 ${className ?? ""}`}
  >
    <div className="flex h-10 items-center gap-4 border-gray-alpha-400 border-b px-5 text-[11px] text-gray-900 uppercase tracking-[0.18em]">
      <span className="truncate">{title}</span>
      {note ? <span className="ml-auto shrink-0">{note}</span> : null}
    </div>
    {children}
  </div>
);
