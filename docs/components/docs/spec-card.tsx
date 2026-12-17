import { Badge, type BadgeVariant } from "@vercel/geistdocs/components/badge";
import type { ReactNode } from "react";

interface SpecCardProps {
  badge?: string;
  badgeVariant?: BadgeVariant;
  children: ReactNode;
  title: string;
}

export const SpecCard = ({
  title,
  badge,
  badgeVariant = "gray",
  children,
}: SpecCardProps) => (
  <div className="not-prose my-5 rounded-lg border border-gray-alpha-400 bg-background-100 p-4">
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-gray-alpha-400 border-b pb-2.5">
      <div className="font-medium text-gray-1000 text-sm">{title}</div>
      {badge ? (
        <Badge contrast="low" size="sm" variant={badgeVariant}>
          {badge}
        </Badge>
      ) : null}
    </div>
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-[160px_1fr]">
      {children}
    </dl>
  </div>
);

interface KvProps {
  children: ReactNode;
  label: string;
}

export const Kv = ({ label, children }: KvProps) => (
  <>
    <dt className="font-medium text-gray-900">{label}</dt>
    <dd className="text-gray-1000 leading-6 [&_code]:font-mono [&_code]:text-[13px]">
      {children}
    </dd>
  </>
);
