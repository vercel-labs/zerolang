import Link from "next/link";
import { Code, HexListing } from "../../components/code";

export const metadata = {
  title: "Examples",
  description:
    "Two complete zerolang leaves: a byte sum and a byte maximum, with hex, tests, and observed output.",
};

const sumRows = [
  { offset: 0x00, bytes: "31 c0", comment: "xor eax, eax" },
  { offset: 0x02, bytes: "31 c9", comment: "xor ecx, ecx" },
  { offset: 0x04, bytes: "48 39 f1", comment: "cmp rcx, rsi" },
  { offset: 0x07, bytes: "73 0b", comment: "jae 0014 (done)" },
  { offset: 0x09, bytes: "0f b6 14 0f", comment: "movzx edx, byte [rdi+rcx]" },
  { offset: 0x0d, bytes: "01 d0", comment: "add eax, edx" },
  { offset: 0x0f, bytes: "48 ff c1", comment: "inc rcx" },
  { offset: 0x12, bytes: "eb f0", comment: "jmp 0004 (loop)" },
  { offset: 0x14, bytes: "c3", comment: "ret" },
];

const maxRows = [
  { offset: 0x00, bytes: "31 c0", comment: "xor eax, eax" },
  { offset: 0x02, bytes: "31 c9", comment: "xor ecx, ecx" },
  { offset: 0x04, bytes: "48 39 f1", comment: "cmp rcx, rsi" },
  { offset: 0x07, bytes: "73 0e", comment: "jae 0017 (done)" },
  { offset: 0x09, bytes: "0f b6 14 0f", comment: "movzx edx, byte [rdi+rcx]" },
  { offset: 0x0d, bytes: "39 c2", comment: "cmp edx, eax" },
  { offset: 0x0f, bytes: "0f 47 c2", comment: "cmova eax, edx" },
  { offset: 0x12, bytes: "48 ff c1", comment: "inc rcx" },
  { offset: 0x15, bytes: "eb ed", comment: "jmp 0004 (loop)" },
  { offset: 0x17, bytes: "c3", comment: "ret" },
];

export default function ExamplesPage() {
  return (
    <div className="page">
      <h1>Examples</h1>
      <p className="lede">
        Two leaves, each complete and each small enough for a v1 range. Both return a single
        integer, which the envelope prints in decimal.
      </p>

      <h2>Sum of the input bytes</h2>
      <p>
        The leaf adds every byte of the input into a 64-bit accumulator. Each byte contributes its
        unsigned value, so the result for the input <code>abc</code> is 97 + 98 + 99 = 294.
      </p>
      <HexListing
        rows={sumRows}
        caption="leaf_sum, 21 bytes in a 128-byte range. The listing decodes to the instructions in the comments."
      />
      <p>
        The loop has one checked bound (<code>rcx &lt; len</code>, guarded by{" "}
        <code>cmp rcx, rsi</code> and <code>jae</code>) and monotone progress on the back edge (
        <code>inc rcx</code>). The accumulator is <code>eax</code>, which <code>xor eax, eax</code>{" "}
        zeroes before the loop, so the full 64-bit <code>rax</code> holds the result.
      </p>
      <table>
        <thead>
          <tr>
            <th>Case</th>
            <th>stdin_hex</th>
            <th>stdout</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>empty</td>
            <td>
              <code>&quot;&quot;</code>
            </td>
            <td>
              <code>0</code>
            </td>
          </tr>
          <tr>
            <td>abc</td>
            <td>
              <code>616263</code>
            </td>
            <td>
              <code>294</code>
            </td>
          </tr>
          <tr>
            <td>zerolang-line</td>
            <td>
              <code>7a65726f6c616e670a</code>
            </td>
            <td>
              <code>876</code>
            </td>
          </tr>
          <tr>
            <td>high-bytes</td>
            <td>
              <code>80ff</code>
            </td>
            <td>
              <code>383</code>
            </td>
          </tr>
          <tr>
            <td>zero-byte</td>
            <td>
              <code>00</code>
            </td>
            <td>
              <code>0</code>
            </td>
          </tr>
          <tr>
            <td>ff-ff</td>
            <td>
              <code>ffff</code>
            </td>
            <td>
              <code>510</code>
            </td>
          </tr>
        </tbody>
      </table>

      <h2>Maximum input byte</h2>
      <p>
        The second leaf returns the largest byte value in the input, or 0 for empty input because
        the accumulator starts at 0. It compares each byte with the current maximum and moves the
        byte into <code>eax</code> only when it is larger.
      </p>
      <HexListing
        rows={maxRows}
        caption="leaf_max, 24 bytes in a 128-byte range."
      />
      <p>
        <code>cmova</code> is a conditional move on the flags from <code>cmp edx, eax</code>, so
        the loop takes the same path for equal bytes as for smaller ones. The maximum is the
        largest unsigned byte value, 255.
      </p>
      <table>
        <thead>
          <tr>
            <th>Case</th>
            <th>stdin_hex</th>
            <th>stdout</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>empty</td>
            <td>
              <code>&quot;&quot;</code>
            </td>
            <td>
              <code>0</code>
            </td>
          </tr>
          <tr>
            <td>abc</td>
            <td>
              <code>616263</code>
            </td>
            <td>
              <code>99</code>
            </td>
          </tr>
          <tr>
            <td>zerolang-line</td>
            <td>
              <code>7a65726f6c616e670a</code>
            </td>
            <td>
              <code>122</code>
            </td>
          </tr>
          <tr>
            <td>high-bytes</td>
            <td>
              <code>80ff</code>
            </td>
            <td>
              <code>255</code>
            </td>
          </tr>
          <tr>
            <td>zero-byte</td>
            <td>
              <code>00</code>
            </td>
            <td>
              <code>0</code>
            </td>
          </tr>
          <tr>
            <td>ff-ff</td>
            <td>
              <code>ffff</code>
            </td>
            <td>
              <code>255</code>
            </td>
          </tr>
        </tbody>
      </table>

      <h2>How these listings were checked</h2>
      <p>
        Both byte sequences were decoded with{" "}
        <code>objdump -D -b binary -m i386:x86-64</code>, and the offsets and instruction lengths
        in the comments match that disassembly. Each leaf was then loaded into executable memory
        and called with the leaf ABI, <code>rdi</code> pointing at the input and <code>rsi</code>{" "}
        holding its length. The stdout column above is the returned integer for each case.
      </p>
      <p>
        Neither leaf uses an instruction outside the v1 allowlist, a <code>syscall</code>, an
        indirect branch, or a loop without a checked bound. The evaluator that performs the full
        static and behavioral verification is specified in the{" "}
        <a href="https://github.com/vercel-labs/zerolang/blob/next/docs/artifact-contract.md">
          artifact contract
        </a>{" "}
        and is not part of release 0.10.0, so these listings have not been through it.
      </p>

      <h2>Use a listing in a project</h2>
      <p>
        Put the byte sequence in a range with the <code>edit</code> shape that the{" "}
        <Link href="/cli">CLI reference</Link> shows, and give the same cases to{" "}
        <code>tests/public.json</code> with <code>&quot;\n&quot;</code> after each number, because
        the envelope prints one decimal line.
      </p>
      <Code caption="Public cases for the first leaf.">
        {`{
  "cases": [
    { "name": "empty", "stdin_hex": "", "stdout": "0\\n", "exit": 0 },
    { "name": "abc", "stdin_hex": "616263", "stdout": "294\\n", "exit": 0 }
  ]
}`}
      </Code>
    </div>
  );
}
