import type { ReactNode } from "react";

/** A panel with square corners, as an inscribed tablet has: a label over its body. */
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

/** A rule between sections: a Greek key, drawn as one hairline. */
export const Meander = () => (
  <svg
    aria-hidden="true"
    className="block h-4 w-full text-gray-alpha-400"
    role="presentation"
  >
    <defs>
      <pattern
        height="16"
        id="meander"
        patternUnits="userSpaceOnUse"
        width="20"
      >
        <path
          d="M0 15.5 H20 M15.5 15.5 V3.5 H5.5 V11.5 H11.5 V7.5"
          fill="none"
          stroke="currentColor"
          strokeWidth="1"
        />
      </pattern>
    </defs>
    <rect fill="url(#meander)" height="16" width="100%" />
  </svg>
);

/**
 * A column whose fluting is a hex dump: the capital and the base are drawn, and the shaft is the
 * program's own bytes, five to a row, repeated to the column's height.
 */
export const Column = ({ bytes }: { bytes: readonly string[] }) => {
  const rows: string[] = [];
  for (let row = 0; row < 90; row++) {
    const at = (row * 5) % bytes.length;
    rows.push(
      Array.from({ length: 5 }, (_, i) => bytes[(at + i) % bytes.length]).join(
        " "
      )
    );
  }

  return (
    <div aria-hidden="true" className="flex h-full w-[116px] flex-col text-gray-700">
      <svg className="block w-full shrink-0" viewBox="0 0 116 34">
        <path
          d="M0.5 0.5 H115.5 V9.5 H0.5 Z M7 9.5 L20 25.5 H96 L109 9.5 M20 29.5 H96 M20 33.5 H96"
          fill="none"
          stroke="currentColor"
          strokeWidth="1"
        />
      </svg>
      {/* The bytes take no height of their own: the shaft is as tall as what stands beside it. */}
      <div className="relative mx-5 min-h-0 flex-1 overflow-hidden border-current border-x">
        <pre className="absolute inset-x-0 top-0 text-center font-mono text-[8px] leading-[11px] opacity-70">
          {rows.join("\n")}
        </pre>
      </div>
      <svg className="block w-full shrink-0" viewBox="0 0 116 30">
        <path
          d="M20 0.5 H96 M16 4.5 H100 M12 4.5 H104 V13.5 H12 Z M0.5 17.5 H115.5 V29.5 H0.5 Z"
          fill="none"
          stroke="currentColor"
          strokeWidth="1"
        />
      </svg>
    </div>
  );
};
