/**
 * A hex listing, framed by instruction: the offset, the bytes, and the comment after `;`.
 * The bytes are the program. The offsets and comments are dimmed, as the verifier ignores them.
 */
export const Hex = ({
  lines,
  className,
}: {
  lines: readonly (readonly [offset: string, bytes: string, comment: string])[];
  className?: string;
}) => (
  <pre
    className={`overflow-x-auto font-mono text-[13px] leading-7 ${className ?? ""}`}
  >
    {lines.map(([offset, bytes, comment]) => (
      <span className="block" key={offset}>
        <span className="text-gray-700">{offset}:</span>{" "}
        <span className="text-gray-1000">{bytes.padEnd(13)}</span>{" "}
        <span className="text-gray-900">; {comment}</span>
      </span>
    ))}
  </pre>
);
