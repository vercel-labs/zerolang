import type { ReactNode } from "react";

interface NumProps {
  children: ReactNode;
}

export const Num = ({ children }: NumProps) => (
  <span className="block whitespace-nowrap text-right font-mono text-[13px] tabular-nums">
    {children}
  </span>
);
