import Link from "next/link";
import { Code, HexListing } from "../components/code";

export default function Home() {
  return (
    <div className="page page-wide">
      <p className="eyebrow">Release 0.10.0</p>
      <h1>zerolang</h1>
      <p className="lede">
        zerolang is a development system for programs written directly as hex machine code. An
        author, usually a model, writes the bytes. An independent verifier checks the whole image
        and runs it in an isolated guest before the change is accepted. There is no source
        language, no compiler, no assembler, and no linker.
      </p>

      <dl className="facts">
        <div>
          <dt>Release</dt>
          <dd>0.10.0</dd>
        </div>
        <div>
          <dt>Install</dt>
          <dd>npm i -g zerolang</dd>
        </div>
        <div>
          <dt>Target</dt>
          <dd>linux-x86_64</dd>
        </div>
        <div>
          <dt>Image</dt>
          <dd>static PIE ELF64</dd>
        </div>
        <div>
          <dt>Leaf ABI</dt>
          <dd>zerolang-leaf-v1</dd>
        </div>
        <div>
          <dt>Contract</dt>
          <dd>v1</dd>
        </div>
      </dl>

      <h2>What a program is</h2>
      <p>
        A program is one executable file named <code>app</code>, plus a project directory that
        records the intent, the public test cases, and the verifier&apos;s record of what it
        accepted. The executable is the program. Nothing is translated before it runs.
      </p>
      <Code caption="Project layout on disk. The executable is the only source of truth.">
        {`project/
  app                the program: one static ELF64 executable
  intent.md          behavior, non-goals, resource limits, ambiguity rulings
  tests/public.json  literal input and output bytes for the author to see
  receipt.json       the verifier's authenticated record of the accepted image
  revisions/         immutable prior images, published through one pointer`}
      </Code>
      <p>
        Code is written into named byte ranges inside a pinned executable envelope. Each range
        has a fixed entry address and a fixed capacity, so an edit replaces bytes in place and
        moves nothing else in the program. A v1 leaf is at most 128 bytes of scalar or
        single-bounded-loop logic, and receives its input through two registers:
      </p>
      <Code caption="Leaf ABI. The envelope owns input, output, and process exit; the leaf owns the computation.">
        {`rdi = const uint8_t *buf    input bytes, read-only, 0 <= rsi <= 4096
rsi = uint64_t     len
rax = int64_t      result, printed in decimal by the envelope`}
      </Code>

      <h2>A leaf that sums the bytes on stdin</h2>
      <p>
        This range is 21 bytes. It adds each input byte into a 64-bit accumulator and returns
        the total, which the envelope prints in decimal. The comments are a read-only lens: the
        verifier parses only the hex bytes and discards everything after <code>;</code>.
      </p>
      <HexListing
        caption="leaf_sum, 21 bytes, in a 128-byte range. Decoded with objdump -D -b binary -m i386:x86-64."
        rows={[
          { offset: 0x00, bytes: "31 c0", comment: "xor eax, eax" },
          { offset: 0x02, bytes: "31 c9", comment: "xor ecx, ecx" },
          { offset: 0x04, bytes: "48 39 f1", comment: "cmp rcx, rsi" },
          { offset: 0x07, bytes: "73 0b", comment: "jae 0014 (done)" },
          { offset: 0x09, bytes: "0f b6 14 0f", comment: "movzx edx, byte [rdi+rcx]" },
          { offset: 0x0d, bytes: "01 d0", comment: "add eax, edx" },
          { offset: 0x0f, bytes: "48 ff c1", comment: "inc rcx" },
          { offset: 0x12, bytes: "eb f0", comment: "jmp 0004 (loop)" },
          { offset: 0x14, bytes: "c3", comment: "ret" },
        ]}
      />
      <p>
        The loop has one checked bound (<code>rcx &lt; len</code>) and monotone progress on the
        back edge (<code>inc rcx</code>), which is the only loop shape v1 accepts. The range
        contains no <code>syscall</code>, no indirect branch, and no instruction outside the
        scalar allowlist.
      </p>
      <p>
        A static pass is not enough. The verifier also runs the image in a disposable guest
        against the public cases and its own hidden vectors. If every check passes, it publishes
        an immutable revision and a fresh <code>receipt.json</code>:
      </p>
      <Code caption="receipt.json excerpt for the accepted image. Digests are abbreviated; the fields are the ones the artifact contract requires.">
        {`{
  "app_digest":      "sha256:9f2c...",
  "intent_digest":   "sha256:41b7...",
  "tests_digest":    "sha256:7d50...",
  "parent_digest":   null,
  "verifier":        "zerolang 0.10.0, policy v1",
  "target":          "linux-x86_64",
  "abi":             "zerolang-leaf-v1",
  "envelope_digest": "sha256:c07f...",
  "results":         { "public": "6/6", "hidden": "pass" },
  "ranges": [
    {
      "range_id":  "leaf_sum",
      "file_offset": 4096,
      "image_relative_va": 4096,
      "capacity":  128,
      "used_length": 21,
      "digest":    "sha256:3ae1...",
      "allowed_edges": [0]
    }
  ]
}`}
      </Code>

      <h2>Two operations</h2>
      <p>
        The evaluator exposes the two operations a client needs, each with a <code>--json</code>
        payload. <code>observe</code> is read-only. <code>edit</code> is the only write path, and
        it takes exactly one shape.
      </p>
      <table>
        <thead>
          <tr>
            <th>Operation</th>
            <th>Input</th>
            <th>Effect</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>observe</code>
            </td>
            <td>range id, byte budget</td>
            <td>
              Range bytes, digest, capacity, decoded instruction boundaries, register facts,
              allowed branch targets, and the current receipt.
            </td>
          </tr>
          <tr>
            <td>
              <code>edit</code>
            </td>
            <td>
              <code>base_digest</code>, <code>range_id</code>, <code>offset</code>,{" "}
              <code>expected_hex</code>, <code>new_hex</code>
            </td>
            <td>
              One equal-length byte replacement, verified in full, then published as a new
              revision or refused without side effects.
            </td>
          </tr>
        </tbody>
      </table>
      <p>
        An edit is bound to a base digest, must match the expected old bytes, and may not exceed
        the range capacity. Every byte outside the declared span must stay identical. A stale
        base fails and changes nothing. Branch displacements are supplied by the author; the
        verifier never relaxes a branch, relocates code, or rewrites an edge.
      </p>

      <h2>Release status</h2>
      <p>
        0.10.0 ships the v1 artifact contract and the evaluator scaffold. The evaluator reports
        its version and usage, and it builds identically under Node and with{" "}
        <code>scriptc --strict</code>. The decoders, the leaf verifier, the isolated host runner,
        and the benchmark harness are not in this release.
      </p>
      <ul className="cards">
        <li>
          <Link href="/install">Install zerolang</Link>
          <p>Install release 0.10.0 with npm and check the evaluator version.</p>
        </li>
        <li>
          <Link href="/getting-started">Get started</Link>
          <p>Create a project, read a range, and make a first verified edit.</p>
        </li>
        <li>
          <Link href="/program-format">Program format</Link>
          <p>The project directory, the envelope, the leaf ABI, and the receipt.</p>
        </li>
        <li>
          <Link href="/examples">Examples</Link>
          <p>Two complete leaves with their hex, tests, and observed output.</p>
        </li>
      </ul>
    </div>
  );
}
