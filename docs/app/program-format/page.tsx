import Link from "next/link";
import { Code, HexListing } from "../../components/code";

export const metadata = {
  title: "Program format",
  description:
    "The zerolang v1 program format: the project directory, the app envelope, the leaf ABI, intent, tests, the receipt, and the rules an edit must satisfy.",
};

export default function ProgramFormatPage() {
  return (
    <div className="page">
      <h1>Program format</h1>
      <p className="lede">
        A zerolang program is one static executable plus the records that describe what it must do
        and what was verified. This page describes format v1 for{" "}
        <code>linux-x86_64</code>. The{" "}
        <a href="https://github.com/vercel-labs/zerolang/blob/next/docs/artifact-contract.md">
          artifact contract
        </a>{" "}
        is the normative document.
      </p>

      <h2>Project directory</h2>
      <Code>
        {`project/
  app                the program: one static ELF64 executable
  intent.md          behavior, non-goals, resource limits, ambiguity rulings
  tests/
    public.json      literal test cases, visible to the author
  receipt.json       the evaluator's record of what was verified
  revisions/         immutable prior accepted images, published through one pointer`}
      </Code>
      <p>
        There is no parallel source tree, no per-module hex directory, and no build step. A module
        is a named byte range inside <code>app</code>.
      </p>

      <h2>app</h2>
      <p>
        <code>app</code> is a single ELF64 file. It is position-independent and static: no{" "}
        <code>PT_INTERP</code>, no dynamic imports, and no relocations at load time. Its segments
        are separated with write and execute permissions never combined: an{" "}
        <code>RX</code> code segment, an <code>R</code> constants segment, an{" "}
        <code>RW</code> scratch segment, and a non-executable stack.
      </p>
      <p>
        The envelope around the authored ranges is pinned. Its bytes and digest are fixed for a
        profile, and the verifier checks the envelope digest separately from the ranges it
        contains. Each authored range has a fixed entry address and a fixed capacity, and unused
        capacity is filled with <code>0xCC</code> (trap) padding. In v1 the envelope reads up to
        4096 bytes from stdin, calls one leaf, prints the returned integer in decimal on stdout,
        and exits. The envelope owns the process boundary; the leaf owns the computation.
      </p>
      <table>
        <thead>
          <tr>
            <th>Property</th>
            <th>v1 value</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Target</td>
            <td>
              Linux <code>x86_64</code>, static PIE ELF64
            </td>
          </tr>
          <tr>
            <td>Input</td>
            <td>stdin, up to 4096 bytes, passed as a read-only buffer</td>
          </tr>
          <tr>
            <td>Output</td>
            <td>One integer, printed in decimal</td>
          </tr>
          <tr>
            <td>Leaf size</td>
            <td>At most 128 bytes of scalar or single-bounded-loop logic</td>
          </tr>
          <tr>
            <td>Padding</td>
            <td>
              <code>0xCC</code> up to the range capacity
            </td>
          </tr>
        </tbody>
      </table>

      <h2>Leaf ABI</h2>
      <Code>
        {`rdi = const uint8_t *buf    input bytes, read-only, 0 <= rsi <= 4096
rsi = uint64_t     len
rax = int64_t      result, printed in decimal by the envelope`}
      </Code>
      <ul>
        <li>
          The leaf may read <code>buf[0 .. len-1]</code> and nothing else.
        </li>
        <li>No mutable globals, no heap, no allocator, no shared runtime, no lazy binding.</li>
        <li>
          Callee-saved registers (<code>rbx</code>, <code>rbp</code>, <code>r12</code> to{" "}
          <code>r15</code>) and <code>rsp</code> must be balanced on every return.
        </li>
        <li>Stack use is bounded by the profile.</li>
      </ul>
      <p>
        There is one target. A program for a second instruction set is a second implementation,
        not a recompile, so v1 defines no other platform.
      </p>

      <h2>intent.md</h2>
      <p>
        Plain prose with four jobs: the behavior, stated precisely enough to decide edge cases;
        explicit non-goals; resource budgets for input size, time, and memory; and the ruling made
        wherever the intent was ambiguous. Acceptance criteria are frozen before bytes change, and
        editing intent and editing bytes are separate steps. A <Link href="/getting-started">worked
        intent</Link> is on the getting started page.
      </p>

      <h2>tests/public.json</h2>
      <p>
        Literal cases only. <code>stdin_hex</code> is the input as hex. <code>stdout</code> is
        compared byte for byte. <code>exit</code> is the expected exit status, and{" "}
        <code>limits</code> carries the wall clock and resident memory allowed for the case.
      </p>
      <Code>
        {`{
  "cases": [
    {
      "name": "empty",
      "stdin_hex": "",
      "stdout": "0\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    }
  ]
}`}
      </Code>
      <p>
        No expressions, no embedded scripts, and no test framework. Anything that needs
        computation to produce an expected value belongs in an oracle owned by the evaluator.
        Public cases are examples for the author; the evaluator also runs hidden vectors, and a
        disagreement between the two fails the program.
      </p>

      <h2>receipt.json</h2>
      <p>
        The evaluator produces and authenticates the receipt. It is written only after an image is
        accepted, and it binds the following fields.
      </p>
      <table>
        <thead>
          <tr>
            <th>Field</th>
            <th>Binds</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>app_digest</code>
            </td>
            <td>Digest of the exact accepted image</td>
          </tr>
          <tr>
            <td>
              <code>intent_digest</code>, <code>tests_digest</code>
            </td>
            <td>Digests of the specification the image was accepted against</td>
          </tr>
          <tr>
            <td>
              <code>parent_digest</code>
            </td>
            <td>Digest of the prior accepted image, or <code>null</code> for the first</td>
          </tr>
          <tr>
            <td>
              <code>verifier</code>
            </td>
            <td>Verifier name, version, and the policy profile it applied</td>
          </tr>
          <tr>
            <td>
              <code>target</code>
            </td>
            <td>
              Instruction set and operating system, <code>linux-x86_64</code> in v1
            </td>
          </tr>
          <tr>
            <td>
              <code>abi</code>
            </td>
            <td>
              Leaf ABI, <code>zerolang-leaf-v1</code> in v1
            </td>
          </tr>
          <tr>
            <td>
              <code>results</code>
            </td>
            <td>Per-case pass or fail for the public suite and the hidden suite</td>
          </tr>
          <tr>
            <td>
              <code>ranges</code>
            </td>
            <td>One record per named range</td>
          </tr>
          <tr>
            <td>
              <code>envelope_digest</code>
            </td>
            <td>Digest of the pinned envelope for the profile</td>
          </tr>
        </tbody>
      </table>
      <Code caption="Range record.">
        {`{
  "range_id": "leaf_sum",
  "file_offset": 4096,
  "image_relative_va": 4096,
  "capacity": 128,
  "used_length": 21,
  "digest": "sha256:...",
  "allowed_edges": [0]
}`}
      </Code>
      <p>
        <code>used_length</code> never exceeds <code>capacity</code>.{" "}
        <code>allowed_edges</code> lists the only offsets inside the range that code outside the
        range may branch to. Symbol and reference indices are recomputed from the checked profile
        and the actual bytes on every verification; a receipt never carries semantic metadata that
        the verifier would trust instead of reading the bytes. A receipt supplied by an author
        grants nothing.
      </p>

      <h2>Revisions</h2>
      <p>
        Every accepted image is stored as an immutable snapshot under <code>revisions/</code>, and
        publication is a single atomic pointer swap after the writes are durable. A reader sees
        either the prior revision or the new one, never a mixture. A transaction whose{" "}
        <code>base_digest</code> no longer matches the current revision fails cleanly and changes
        nothing. Rollback selects a prior verified revision pointer and never rewrites history.
      </p>

      <h2>The byte view</h2>
      <p>
        Hex is the default view of a program, framed by decoded instruction: one instruction per
        line, each prefixed with its byte offset inside the range, with an optional assembly
        comment after <code>;</code>.
      </p>
      <HexListing
        rows={[
          { offset: 0x00, bytes: "31 c0", comment: "xor eax, eax" },
          { offset: 0x02, bytes: "48 85 f6", comment: "test rsi, rsi" },
          { offset: 0x05, bytes: "74 0d", comment: "jz 0014" },
        ]}
      />
      <p>
        The parse rule is strict: only the hex bytes are parsed. Everything after{" "}
        <code>;</code> to the end of the line is discarded first. A comment never influences
        emitted bytes, never encodes an instruction, and never introduces a label, macro,
        directive, or fixup. The same rule applies to any other view, such as spaced hex pairs or a
        decimal byte array: bytes in, bytes out, nothing assembled in between.
      </p>

      <h2>What an edit must satisfy</h2>
      <p>
        <code>edit</code> is the only write primitive, and it has one shape:{" "}
        <code>(base_digest, range_id, offset, expected_hex, new_hex)</code>. Every rule below is
        mandatory.
      </p>
      <ol>
        <li>
          <strong>Bound to a base.</strong> <code>base_digest</code> must equal the current
          revision digest. A stale base fails without side effects.
        </li>
        <li>
          <strong>Equal length into a fixed slot.</strong> The new bytes are written at{" "}
          <code>(range_id, offset)</code> after <code>expected_hex</code> is checked byte for
          byte. <code>used_length</code> may not exceed <code>capacity</code>; growth beyond
          capacity is rejected, not relocated.
        </li>
        <li>
          <strong>Slack is trap padding.</strong> Bytes up to capacity are filled with{" "}
          <code>0xCC</code>.
        </li>
        <li>
          <strong>Byte identity outside the span.</strong> Every byte outside the declared span
          must be identical to the prior image, proved by digests over the prefix and suffix
          regions.
        </li>
        <li>
          <strong>Entry addresses do not move.</strong> A range entry address is fixed for the
          profile, so callers and later addresses are unaffected by an edit.
        </li>
        <li>
          <strong>References are re-derived.</strong> Direct branch and call targets are
          recomputed from the decoded bytes. Moving an instruction means supplying corrected
          relative displacements; the verifier never relaxes a branch, relocates code, inserts a
          trampoline, or rewrites an edge.
        </li>
        <li>
          <strong>No entry into the range interior.</strong> Nothing outside the range may branch
          to an offset not listed in <code>allowed_edges</code>, and nothing may fall through into{" "}
          <code>0xCC</code> padding.
        </li>
        <li>
          <strong>Nothing runs until everything verifies.</strong> The static verifier and the
          isolated guest must both pass before publication, and publication is atomic.
        </li>
        <li>
          <strong>No patch language.</strong> There is no slot allocation, no spill, no auto-grow,
          and no multi-step patch script. One edit is one conditional equal-length replacement.
        </li>
      </ol>

      <h2>What verification checks</h2>
      <ul>
        <li>
          The pinned envelope matches its recorded digest, segment lengths and permissions match
          the profile, and the stack is not executable.
        </li>
        <li>
          The image is byte-identical to the prior revision outside the declared span.
        </li>
        <li>
          The used region decodes with the built-in allowlist decoder and with an independent
          external decoder. Any disagreement on an instruction boundary, a length, or an opcode
          class rejects the candidate, and a missing oracle fails closed.
        </li>
        <li>
          Only the v1 scalar subset is accepted: data movement and arithmetic, comparison,
          conditional moves and sets, short and near jumps, callee-saved push and pop, and{" "}
          <code>ret</code>.
        </li>
        <li>
          <code>syscall</code>, <code>sysenter</code>, <code>int</code>, <code>hlt</code>,{" "}
          <code>ud2</code>, <code>rdtsc</code>, indirect jumps and calls, SIMD and VEX encodings,
          redundant prefixes, unknown opcodes, overlapping instructions, and unreachable trailing
          payload are rejected without exception.
        </li>
        <li>
          Loops have one shape: a checked input bound (<code>len == 0</code> guard, or{" "}
          <code>idx &lt; len</code>) and monotone progress on every back edge.
        </li>
        <li>
          Memory access stays inside the input buffer and the leaf&apos;s own bounded stack frame.
        </li>
        <li>Any fact the verifier cannot prove is a rejection, not a warning.</li>
      </ul>

      <h2>Failure codes</h2>
      <p>
        A refused transaction reports one code, plus <code>offset</code> and <code>bytesHex</code>{" "}
        where they apply. An unknown or ambiguous condition maps to <code>undecodable</code> or{" "}
        <code>envelope-mismatch</code>. It never maps to success.
      </p>
      <table>
        <thead>
          <tr>
            <th>Code</th>
            <th>Reported when</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>stale-base</code>
            </td>
            <td>The base digest is not the current revision digest</td>
          </tr>
          <tr>
            <td>
              <code>range-unknown</code>
            </td>
            <td>The range id is not in the profile</td>
          </tr>
          <tr>
            <td>
              <code>expected-mismatch</code>
            </td>
            <td>The expected bytes differ from the bytes at the offset</td>
          </tr>
          <tr>
            <td>
              <code>capacity-overflow</code>
            </td>
            <td>The edit would push used length past capacity</td>
          </tr>
          <tr>
            <td>
              <code>envelope-mismatch</code>
            </td>
            <td>The envelope does not match the pinned profile or its digest</td>
          </tr>
          <tr>
            <td>
              <code>outside-span-changed</code>
            </td>
            <td>A byte outside the declared span differs from the prior image</td>
          </tr>
          <tr>
            <td>
              <code>undecodable</code>
            </td>
            <td>The used region does not decode, or the cause is ambiguous</td>
          </tr>
          <tr>
            <td>
              <code>decoder-disagreement</code>
            </td>
            <td>The built-in decoder and the external decoder disagree</td>
          </tr>
          <tr>
            <td>
              <code>opcode-not-allowed</code>
            </td>
            <td>An instruction is outside the v1 allowlist</td>
          </tr>
          <tr>
            <td>
              <code>overlapping-instruction</code>
            </td>
            <td>Two decoded instructions overlap</td>
          </tr>
          <tr>
            <td>
              <code>edge-out-of-range</code>
            </td>
            <td>A branch or call target leaves the range or the image</td>
          </tr>
          <tr>
            <td>
              <code>edge-into-trap</code>
            </td>
            <td>Control flow reaches <code>0xCC</code> padding</td>
          </tr>
          <tr>
            <td>
              <code>entry-into-interior</code>
            </td>
            <td>
              Code outside the range branches to an offset that is not an allowed edge
            </td>
          </tr>
          <tr>
            <td>
              <code>missing-bound-guard</code>
            </td>
            <td>A loop has no checked input bound</td>
          </tr>
          <tr>
            <td>
              <code>non-monotone-back-edge</code>
            </td>
            <td>A back edge makes no monotone progress</td>
          </tr>
          <tr>
            <td>
              <code>stack-imbalance</code>
            </td>
            <td>
              <code>rsp</code> or a callee-saved register is unbalanced on return
            </td>
          </tr>
          <tr>
            <td>
              <code>illegal-memory-access</code>
            </td>
            <td>Memory outside the input buffer or the leaf frame is read or written</td>
          </tr>
          <tr>
            <td>
              <code>hidden-vector-mismatch</code>
            </td>
            <td>A hidden case disagrees with the image</td>
          </tr>
          <tr>
            <td>
              <code>guest-fault</code>
            </td>
            <td>The candidate faulted in the guest</td>
          </tr>
          <tr>
            <td>
              <code>limit-exceeded</code>
            </td>
            <td>CPU time, memory, output size, or wall clock exceeded the limit</td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}
