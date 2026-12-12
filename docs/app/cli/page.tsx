import Link from "next/link";
import { Code } from "../../components/code";

export const metadata = {
  title: "CLI reference",
  description:
    "The zerolang-eval command surface in release 0.10.0: version, help, JSON payloads and exit codes.",
};

export default function CliPage() {
  return (
    <div className="page">
      <h1>CLI reference</h1>
      <p className="lede">
        The evaluator is one command, <code>zerolang-eval</code>. Every command accepts{" "}
        <code>--json</code> for clients that parse output.
      </p>

      <table>
        <thead>
          <tr>
            <th>Command</th>
            <th>Output</th>
            <th>Exit</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>zerolang-eval --version [--json]</code>
            </td>
            <td>Evaluator version, target profile, leaf ABI, and contract revision</td>
            <td>0</td>
          </tr>
          <tr>
            <td>
              <code>zerolang-eval --help [--json]</code>
            </td>
            <td>The usage text, or the command list as JSON</td>
            <td>0</td>
          </tr>
        </tbody>
      </table>
      <p>
        <code>-v</code> is accepted for <code>--version</code> and <code>-h</code> for{" "}
        <code>--help</code>. The words <code>version</code> and <code>help</code> work as
        commands.
      </p>

      <h2>--version</h2>
      <Code caption="JSON payload.">
        {`$ zerolang-eval --version --json
{"name":"zerolang-eval","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}`}
      </Code>
      <table>
        <thead>
          <tr>
            <th>Field</th>
            <th>Value in 0.10.0</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>name</code>
            </td>
            <td>
              <code>zerolang-eval</code>
            </td>
          </tr>
          <tr>
            <td>
              <code>version</code>
            </td>
            <td>
              <code>0.10.0</code>
            </td>
          </tr>
          <tr>
            <td>
              <code>target</code>
            </td>
            <td>
              <code>linux-x86_64</code>
            </td>
          </tr>
          <tr>
            <td>
              <code>leafAbi</code>
            </td>
            <td>
              <code>zerolang-leaf-v1</code>
            </td>
          </tr>
          <tr>
            <td>
              <code>contract</code>
            </td>
            <td>
              <code>v1</code>
            </td>
          </tr>
        </tbody>
      </table>

      <h2>--help</h2>
      <Code caption="JSON payload.">
        {`$ zerolang-eval --help --json
{"name":"zerolang-eval","version":"0.10.0","commands":["--version","--help"]}`}
      </Code>

      <h2>Exit codes and errors</h2>
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Meaning</th>
            <th>Output</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>0</td>
            <td>The command ran</td>
            <td>The requested report on stdout</td>
          </tr>
          <tr>
            <td>2</td>
            <td>No command, or an unknown command</td>
            <td>A diagnostic on stderr; nothing on stdout</td>
          </tr>
        </tbody>
      </table>
      <p>
        With no arguments the evaluator prints the usage text to stderr, prefixed by{" "}
        <code>zerolang-eval: no command given</code>. With an unknown command it prints one JSON
        line to stderr, including when <code>--json</code> is absent:
      </p>
      <Code>{`$ zerolang-eval frobnicate --json
{"ok":false,"error":"unknown-command","command":"frobnicate"}
$ echo $?
2`}</Code>

      <h2>Commands defined by the contract</h2>
      <p>
        The artifact contract defines two further operations. They are not implemented in
        0.10.0, and this release has no other subcommands.
      </p>
      <table>
        <thead>
          <tr>
            <th>Operation</th>
            <th>Input</th>
            <th>Returns</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>observe</code>
            </td>
            <td>
              A range id and a maximum byte count
            </td>
            <td>
              Range bytes, digest, capacity, used length, decoded instruction boundaries, register
              facts, allowed branch targets, the current receipt, and the first failing witness
              after a refused edit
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
              A new immutable revision and a fresh receipt, or a refusal with one of the contract
              failure codes and no change to the project
            </td>
          </tr>
        </tbody>
      </table>
      <p>
        An <code>edit</code> request is one JSON object:
      </p>
      <Code caption="Shape defined by section 9 of the artifact contract.">
        {`{
  "base_digest": "sha256:...",
  "range_id": "leaf_sum",
  "offset": 0,
  "expected_hex": "31 c0 31 c9 48 39 f1 73 0b 0f b6 14 0f 01 d0 48 ff c1 eb f0 c3",
  "new_hex":      "31 c0 31 c9 48 39 f1 73 0b 0f b6 14 0f 01 d0 48 ff c1 eb f0 c3"
}`}
      </Code>
      <p>
        See <Link href="/program-format">program format</Link> for the checks an edit must pass, and the{" "}
        <a href="https://github.com/vercel-labs/zerolang/blob/next/docs/artifact-contract.md">
          artifact contract
        </a>{" "}
        for the normative definitions.
      </p>
    </div>
  );
}
