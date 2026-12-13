import type { ReactNode } from "react";

/** A window, as a terminal or an editor shows one: three dots and a title over its body. */
export const Window = ({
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
    className={`overflow-hidden rounded-xl border border-gray-alpha-400 bg-background-100 ${className ?? ""}`}
  >
    <div className="flex h-10 items-center gap-3 border-gray-alpha-400 border-b px-4">
      <span className="flex gap-1.5">
        <span className="size-2.5 rounded-full bg-gray-alpha-400" />
        <span className="size-2.5 rounded-full bg-gray-alpha-400" />
        <span className="size-2.5 rounded-full bg-gray-alpha-400" />
      </span>
      <span className="truncate font-mono text-gray-900 text-xs">{title}</span>
      {note ? (
        <span className="ml-auto shrink-0 font-mono text-gray-900 text-xs">
          {note}
        </span>
      ) : null}
    </div>
    {children}
  </div>
);
