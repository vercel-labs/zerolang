import Link from "next/link";
import { Code } from "../../components/code";

export const metadata = {
  title: "Getting started",
  description:
    "Install the evaluator, create a zerolang project, and follow the verified edit cycle.",
};

export default function GettingStartedPage() {
  return (
    <div className="page">
      <h1>Getting started</h1>
      <p className="lede">
        Create a project directory, freeze what the program must do, then change bytes. This page
        walks through one leaf that sums the bytes on stdin.
      </p>

      <div className="callout">
        <p>
          Release 0.10.0 ships the artifact contract and the evaluator&apos;s version and help
          commands. <code>observe</code>, <code>edit</code>, and the isolated guest runner are
          specified in the contract and are not part of this release. Steps 5 to 7 describe the
          cycle the contract defines; the parts you can run today are steps 1 to 4.
        </p>
      </div>

      <h2>1. Install the evaluator</h2>
      <Code>{`npm install -g zerolang@0.10.0
zerolang-eval --version --json`}</Code>
      <p>
        The second command prints the version report shown in{" "}
        <Link href="/install">Install</Link>. If it prints{" "}
        <code>{`{"name":"zerolang-eval","version":"0.10.0",...}`}</code>, the installation is
        complete.
      </p>

      <h2>2. Create the project</h2>
      <Code>{`mkdir sum-bytes
cd sum-bytes
mkdir tests`}</Code>
      <p>
        A project holds four artifacts: <code>app</code>, <code>intent.md</code>,{" "}
        <code>tests/public.json</code>, and <code>receipt.json</code>. The evaluator writes{" "}
        <code>app</code> and <code>receipt.json</code>; you write the other two. An empty
        directory is a valid starting point because the first verified edit against a blank
        pinned profile creates the program.
      </p>

      <h2>3. Write the intent</h2>
      <p>
        <code>intent.md</code> is plain prose. It states the behavior precisely enough to decide
        edge cases, lists non-goals and resource budgets, and records a ruling wherever the
        intent was ambiguous. The intent is frozen before bytes change, and it decides whether an
        edit was correct.
      </p>
      <Code caption="intent.md">
        {`# leaf_sum

App prints, in decimal on one line, the sum of the bytes read from stdin.

## Behavior

- Read up to 4096 bytes from stdin.
- Treat each byte as an unsigned value from 0 to 255.
- Accumulate the values without 8-bit wraparound.
- Print the total in decimal, followed by a newline.
- Exit with status 0.

## Non-goals

- No files, no network, no environment variables.
- No input longer than 4096 bytes.
- No negative or signed results.

## Limits

- Wall clock: 2000 ms per case.
- Resident memory: 16 MiB per case.

## Rulings

- Empty input prints 0, not an error.
- A 0x00 byte contributes 0 and is still counted in the length.`}
      </Code>

      <h2>4. Freeze the public cases</h2>
      <p>
        <code>tests/public.json</code> holds literal bytes only. Each case gives the input as
        hex, the exact expected stdout bytes, the exit status, and the limits. It contains no
        expressions, no scripts, and no test framework. Expected values that need computation
        belong in the evaluator&apos;s own oracle, not in the project.
      </p>
      <Code caption="tests/public.json, with the results observed for the leaf on the examples page.">
        {`{
  "cases": [
    {
      "name": "empty",
      "stdin_hex": "",
      "stdout": "0\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    },
    {
      "name": "abc",
      "stdin_hex": "616263",
      "stdout": "294\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    },
    {
      "name": "zerolang-line",
      "stdin_hex": "7a65726f6c616e670a",
      "stdout": "876\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    },
    {
      "name": "high-bytes",
      "stdin_hex": "80ff",
      "stdout": "383\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    },
    {
      "name": "zero-byte",
      "stdin_hex": "00",
      "stdout": "0\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    },
    {
      "name": "ff-ff",
      "stdin_hex": "ffff",
      "stdout": "510\\n",
      "exit": 0,
      "limits": { "wall_ms": 2000, "rss_bytes": 16777216 }
    }
  ]
}`}
      </Code>
      <p>
        These cases are examples, not proof. The evaluator holds separate hidden vectors, and a
        disagreement between a public case and a hidden vector fails the program.
      </p>

      <h2>5. Read the current range</h2>
      <p>
        <code>observe</code> is read-only. Ask for a range and a byte budget, and it returns the
        range bytes, its digest, capacity and used length, decoded instruction boundaries with a
        byte-offset ruler, incoming and outgoing register facts, the allowed branch targets inside
        and outside the range, and the authenticated <code>receipt.json</code> of the current
        revision. If the last edit was refused, it also returns the first failing witness with
        expected and actual output.
      </p>
      <p>
        Read the whole range before editing it. The capacity tells you how many bytes are
        available; the used length and the trap padding tell you what the range currently
        contains; the allowed edges tell you where an edit may send control flow.
      </p>

      <h2>6. Make the edit</h2>
      <p>
        Send one edit with the current base digest, the range id, the offset inside the range, the
        old bytes you expect at that offset, and the new bytes. The new bytes replace the old ones
        in place and must have the same length. The evaluator verifies the whole image and
        publishes a new revision only if every static and behavioral check passes. A stale base,
        a mismatch in the old bytes, or a range that would exceed its capacity is refused with a
        failure code, and the project is left unchanged.
      </p>
      <p>
        The first edit against a blank profile creates the program: it supplies the initial bytes
        for each range. The bytes for the leaf on the <Link href="/examples">examples page</Link> are a
        complete starting point.
      </p>

      <h2>7. Read the receipt</h2>
      <p>
        <code>receipt.json</code> is written by the evaluator only. It binds the accepted image
        digest to the intent digest, the tests digest, the prior revision, the verifier and policy
        it applied, the target, the leaf ABI, the per-case results, one record per range, and the
        envelope digest. A receipt supplied by an author grants nothing: the evaluator re-derives
        it and rejects a forged or stale one.
      </p>
      <p>
        Keep the receipt with the project. It is the record of what was verified, and the next
        edit is bound to the revision digest it names.
      </p>
    </div>
  );
}
