export function Code({ children, caption }: { children: string; caption?: string }) {
  return (
    <figure>
      <pre>
        <code>{children}</code>
      </pre>
      {caption ? <figcaption>{caption}</figcaption> : null}
    </figure>
  );
}

export type HexRow = {
  offset: number;
  bytes: string;
  comment?: string;
};

function pad(value: string, width: number) {
  return value.length >= width ? value : value + " ".repeat(width - value.length);
}

export function HexListing({ rows, caption }: { rows: HexRow[]; caption?: string }) {
  const width = Math.max(0, ...rows.map((row) => row.bytes.length));
  const lines = rows.map(
    (row) =>
      `${row.offset.toString(16).padStart(4, "0").toUpperCase()}:  ${pad(row.bytes, width)}${
        row.comment ? `  ; ${row.comment}` : ""
      }`,
  );

  return (
    <figure>
      <pre className="hex">
        <code>{lines.join("\n")}</code>
      </pre>
      {caption ? <figcaption>{caption}</figcaption> : null}
    </figure>
  );
}
