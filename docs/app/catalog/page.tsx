import { Code } from "../../components/code";

export const metadata = {
  title: "Catalog",
  description:
    "The verified routine catalog: immutable byte bundles that a zerolang program can call instead of re-authoring common work.",
};

export default function CatalogPage() {
  return (
    <div className="page">
      <h1>Catalog</h1>
      <p className="lede">
        The catalog holds audited routines as immutable byte bundles. A program can include a
        routine instead of authoring the same work in its own range.
      </p>

      <div className="callout">
        <p>
          The catalog is defined in section 12 of the artifact contract. Release 0.10.0 ships no
          bundles, so nothing on this page can be called yet.
        </p>
      </div>

      <h2>Bundle layout</h2>
      <p>Each entry is a directory named for its routine and version.</p>
      <Code>
        {`catalog/<name>@<version>/
  intent.md          behavior, non-goals, limits, rulings
  tests/public.json  literal cases
  x86_64.bin         the machine-code bytes
  convention.md      registers, clobbers, stack bytes, bounds, side-effect class
  proof-card.md      correctness, size, latency and throughput against clang -O3 and rustc -O3`}
      </Code>
      <p>
        The bytes are byte-native: there is no source language and no compiled C stub behind
        them. The convention card is what a caller needs in order to use the routine without
        reading its bytes. The proof card records the measurements for the routine as shipped,
        reported as &quot;N× faster&quot; or &quot;N× slower&quot; against the faster of{" "}
        <code>clang -O3</code> and <code>rustc -O3</code>.
      </p>

      <h2>Routines</h2>
      <table>
        <thead>
          <tr>
            <th>Routine</th>
            <th>Work</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>read_stdin</code>
            </td>
            <td>Read a bounded block of input into a buffer.</td>
          </tr>
          <tr>
            <td>
              <code>print_decimal</code>
            </td>
            <td>Write an integer as decimal digits.</td>
          </tr>
          <tr>
            <td>
              <code>parse_int</code>
            </td>
            <td>Convert decimal digits to an integer.</td>
          </tr>
          <tr>
            <td>
              <code>memcpy</code>
            </td>
            <td>Copy a bounded block of bytes.</td>
          </tr>
          <tr>
            <td>
              <code>hash</code>
            </td>
            <td>Reduce a byte range to one integer.</td>
          </tr>
          <tr>
            <td>
              <code>sort</code>
            </td>
            <td>Order a bounded array of bytes.</td>
          </tr>
        </tbody>
      </table>

      <h2>How a routine enters a program</h2>
      <p>
        Catalog bytes are placed directly into read-only <code>RX</code> ranges of the program
        image. There is no linker and no relocator: the address book records{" "}
        <code>&lt;name&gt;@&lt;semver&gt;</code> with the routine&apos;s SHA-256 digest and the
        fixed image-relative address it occupies in a profile. A program includes only the
        routines it needs, and the receipt records each included routine by digest.
      </p>
      <p>
        A routine&apos;s address is part of the profile, so every direct call to it is re-checked
        by the verifier like any other edge. Adding or upgrading a routine creates a new baseline
        profile; it is never an implicit patch to an existing one. Benchmarks charge catalog bytes
        to executable size and report model-authored bytes separately from unchanged catalog
        bytes, so composing a program from routines is never counted as raw generation.
      </p>

      <h2>Proof cards</h2>
      <p>
        Every routine carries a proof card with the same measurements as a program: correctness,
        artifact size and update delta, cold startup, steady-state throughput, peak memory, and
        accepted-edit turnaround. The card is part of the bundle and changes only with the
        routine&apos;s version.
      </p>
      <p>
        The bundle layout, the address book, and the proof card fields are normative in{" "}
        <a href="https://github.com/vercel-labs/zerolang/blob/next/docs/artifact-contract.md">
          section 12 of the artifact contract
        </a>
        .
      </p>
    </div>
  );
}
