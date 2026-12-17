export interface SpecMetaItem {
  label: string;
  value: string;
}

interface SpecMetaProps {
  items: readonly SpecMetaItem[];
}

export const SpecMeta = ({ items }: SpecMetaProps) => (
  <dl className="not-prose my-5 flex flex-wrap gap-x-6 gap-y-2 rounded-lg border border-gray-alpha-400 bg-background-100 px-4 py-2.5 font-mono text-xs">
    {items.map((item) => (
      <div className="flex items-baseline gap-1.5" key={item.label}>
        <dt className="font-medium text-gray-900">{item.label}:</dt>
        <dd className="text-gray-1000">{item.value}</dd>
      </div>
    ))}
  </dl>
);
