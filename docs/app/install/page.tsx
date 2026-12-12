import Link from "next/link";
import { Code } from "../../components/code";

export const metadata = {
  title: "Install",
  description: "Install zerolang 0.10.0 from npm, with the install script or from source.",
};

export default function InstallPage() {
  return (
    <div className="page">
      <h1>Install</h1>
      <p className="lede">
        Release 0.10.0 installs from npm and provides the <code>zerolang-eval</code> command.
      </p>

      <table>
        <thead>
          <tr>
            <th>Requirement</th>
            <th>Version</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Node.js</td>
            <td>24 or newer (<code>engines.node</code> is <code>&gt;=24</code>)</td>
          </tr>
          <tr>
            <td>npm</td>
            <td>The version bundled with Node.js 24</td>
          </tr>
          <tr>
            <td>Target platform</td>
            <td>
              Linux <code>x86_64</code>. The v1 contract defines one target, so images built
              elsewhere are out of scope.
            </td>
          </tr>
          <tr>
            <td>clang and lld</td>
            <td>Only when building from source; <code>scriptc</code> links with them</td>
          </tr>
        </tbody>
      </table>

      <h2>Install with npm</h2>
      <Code>{`npm install -g zerolang@0.10.0`}</Code>
      <p>
        If your global prefix needs root, run the same command with <code>sudo</code>, or set a
        prefix you own first: <code>npm config set prefix ~/.npm-global</code>.
      </p>

      <h2>Check the installation</h2>
      <Code caption="Output of release 0.10.0.">
        {`$ zerolang-eval --version --json
{"name":"zerolang-eval","version":"0.10.0","target":"linux-x86_64","leafAbi":"zerolang-leaf-v1","contract":"v1"}`}
      </Code>
      <p>
        Without <code>--json</code> the command prints one line:{" "}
        <code>zerolang-eval 0.10.0 (linux-x86_64)</code>. The exit status is 0. See the{" "}
        <Link href="/cli">CLI reference</Link> for the full surface of this release.
      </p>

      <h2>Install with the install script</h2>
      <p>
        The script installs the same npm package into a directory of its own and prints the
        command to add it to <code>PATH</code>. It does not need root.
      </p>
      <Code>{`curl -fsSL https://zerolang.ai/install.sh | sh`}</Code>
      <table>
        <thead>
          <tr>
            <th>Variable</th>
            <th>Default</th>
            <th>Effect</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>
              <code>ZEROLANG_VERSION</code>
            </td>
            <td>
              <code>0.10.0</code>
            </td>
            <td>Package version to install</td>
          </tr>
          <tr>
            <td>
              <code>ZEROLANG_PREFIX</code>
            </td>
            <td>
              <code>$HOME/.zerolang</code>
            </td>
            <td>Install directory; the command lands in <code>$ZEROLANG_PREFIX/bin</code></td>
          </tr>
        </tbody>
      </table>
      <p>
        The script requires <code>node</code> and <code>npm</code> on <code>PATH</code> and
        exits with status 1 when either is missing.
      </p>

      <h2>Build from source</h2>
      <p>
        The repository holds the evaluator as TypeScript in <code>src/</code>. It runs under
        Node for development and is built with <code>scriptc --strict</code> for the shipped
        binary, and CI fails if the two disagree on any case.
      </p>
      <Code>{`git clone https://github.com/vercel-labs/zerolang
cd zerolang
pnpm install
pnpm run typecheck         # tsc, no emit
pnpm run build             # scriptc build --strict src/index.ts -o dist/zerolang-eval
./dist/zerolang-eval --version --json`}</Code>
      <p>
        Install <code>clang</code> and <code>lld</code> first. On Debian and Ubuntu that is{" "}
        <code>apt-get install clang lld</code>. The repository also provides{" "}
        <code>pnpm run test:node</code>, <code>pnpm run test:strict</code>, and{" "}
        <code>pnpm run test:parity</code>; <code>pnpm test</code> runs all three.
      </p>
    </div>
  );
}
