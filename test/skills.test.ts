import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { ROOT, runCli } from "./harness.ts";
import { parseFrontmatter, moduleRoot, skillsDirCandidates } from "../src/skills/skills.ts";

/** The skill this repository ships, which the command serves. */
const SHIPPED: string = join(ROOT, "skills", "zerolang", "SKILL.md");

type Report = {
  ok: boolean;
  code?: string;
  command?: string;
  directory?: string;
  skills?: { name: string; description: string; content?: string; path: string }[];
  available?: string[];
};

/** A skills directory holding one skill, for the cases that need a different tree. */
function skillsDirectory(name: string): string {
  const directory = mkdtempSync(join(tmpdir(), "zerolang-skills-"));
  mkdirSync(join(directory, name), { recursive: true });
  writeFileSync(
    join(directory, name, "SKILL.md"),
    `---\nname: ${name}\ndescription: A skill named ${name}.\n---\n\n# ${name}\n\nText.\n`,
  );
  return directory;
}

test("moduleRoot reads a module URL whose path holds a space", () => {
  const url = process.platform === "win32"
    ? "file:///C:/zero%20skills/src/skills/skills.ts"
    : "file:///tmp/zero%20skills/src/skills/skills.ts";

  assert.match(moduleRoot(url), /zero skills$/);
});

test("skills directory candidates drop a build root the module URL cannot resolve", () => {
  const saved = process.env.ZEROLANG_SKILLS_DIR;
  process.env.ZEROLANG_SKILLS_DIR = "";
  try {
    const beside = dirname(process.execPath);
    const candidates = skillsDirCandidates("file:///home/runner/zero%2Fskills/src/skills/skills.ts");

    assert.deepEqual(candidates, [
      resolve(join(beside, "skills")),
      resolve(join(beside, "..", "skills")),
      resolve(join(homedir(), ".zerolang", "skills")),
    ]);
  } finally {
    if (saved === undefined) delete process.env.ZEROLANG_SKILLS_DIR;
    else process.env.ZEROLANG_SKILLS_DIR = saved;
  }
});

test("parseFrontmatter joins a description that continues on indented lines", () => {
  const front = parseFrontmatter("---\nname: example\ndescription: First line\n  and the rest\n---\n\n# Example\n");

  assert.deepEqual(front, { name: "example", description: "First line and the rest" });
});

test("parseFrontmatter reads no skill from a file without a name", () => {
  assert.equal(parseFrontmatter("---\ndescription: No name here\n---\n"), null);
  assert.equal(parseFrontmatter("# No frontmatter\n"), null);
  assert.equal(parseFrontmatter("---\nname: example\n"), null);
});

test("skills lists the skill this build ships", () => {
  const result = runCli(["skills"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /^ {2}zerolang {2,}\S/m);
  assert.match(result.stdout, /^ {2}zerolang {2,}.*verified routine catalog/m);
  assert.match(result.stdout, /^ {2}zerolang-apps {2,}\S/m);
  assert.match(result.stdout, /^ {2}zerolang-xplat {2,}\S/m);
});

test("skills list --json reports the name, description, and path", () => {
  const result = runCli(["skills", "list", "--json"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as Report;
  assert.equal(report.ok, true);
  assert.equal(report.command, "skills list");
  assert.deepEqual(
    report.skills?.map((s) => s.name),
    ["zerolang", "zerolang-apps", "zerolang-xplat"],
  );
  const skill = report.skills?.[0];
  assert.equal(skill?.name, "zerolang");
  assert.match(skill?.description ?? "", /zerolang programs as hex bytes/);
  assert.match(skill?.description ?? "", /2339-bundle verified routine catalog/);
  assert.equal(skill?.path, join(ROOT, "skills", "zerolang"));
});

test("skills get prints the shipped SKILL.md byte for byte", () => {
  const result = runCli(["skills", "get", "zerolang"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout, readFileSync(SHIPPED, "utf8"));
  assert.match(result.stdout, /^---\nname: zerolang\n/);
  assert.match(result.stdout, /zero --help/);
});

test("skills get --json reports the same content", () => {
  const result = runCli(["skills", "get", "zerolang", "--json"]);

  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as Report;
  assert.equal(report.ok, true);
  assert.equal(report.command, "skills get");
  assert.equal(report.skills?.[0]?.name, "zerolang");
  assert.equal(report.skills?.[0]?.content, readFileSync(SHIPPED, "utf8"));
});

test("skills get --all prints every skill", () => {
  const result = runCli(["skills", "get", "--all"]);

  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes(readFileSync(SHIPPED, "utf8")));
  assert.ok(result.stdout.includes(readFileSync(join(ROOT, "skills", "zerolang-apps", "SKILL.md"), "utf8")));
  assert.ok(result.stdout.includes(readFileSync(join(ROOT, "skills", "zerolang-xplat", "SKILL.md"), "utf8")));
});

test("skills path prints the directory that holds the skill", () => {
  const result = runCli(["skills", "path", "zerolang"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  const dir = result.stdout.trim();
  assert.equal(dir, join(ROOT, "skills", "zerolang"));
  assert.equal(existsSync(join(dir, "SKILL.md")), true);
});

test("skills path without a name prints the skills directory", () => {
  const result = runCli(["skills", "path"]);

  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), join(ROOT, "skills"));
});

test("skills get refuses a name that is not there", () => {
  const result = runCli(["skills", "get", "zerolang-programs"]);

  assert.equal(result.status, 1);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "skill-unknown");
  assert.deepEqual(report.available, ["zerolang", "zerolang-apps", "zerolang-xplat"]);
});

test("skills refuses a subcommand that is not there", () => {
  const result = runCli(["skills", "install"]);

  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  const report = JSON.parse(result.stderr) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "usage");
});

test("skills get without a name is a usage error", () => {
  const result = runCli(["skills", "get"]);

  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.equal((JSON.parse(result.stderr) as Report).code, "usage");
});

test("ZEROLANG_SKILLS_DIR replaces the directories the command reads", () => {
  const directory = skillsDirectory("example");
  process.env.ZEROLANG_SKILLS_DIR = directory;
  try {
    const list = runCli(["skills", "list", "--json"]);
    assert.equal(list.status, 0);
    const report = JSON.parse(list.stdout) as Report;
    assert.deepEqual(report.skills?.map((skill) => skill.name), ["example"]);

    const get = runCli(["skills", "get", "example"]);
    assert.equal(get.status, 0);
    assert.match(get.stdout, /^---\nname: example\n/);

    // The shipped skill is not in the named directory, so the command does not fall back to it.
    assert.equal(runCli(["skills", "get", "zerolang"]).status, 1);
  } finally {
    delete process.env.ZEROLANG_SKILLS_DIR;
  }
});

test("a skills directory with no SKILL.md is a refusal, not a fallback", () => {
  const directory = mkdtempSync(join(tmpdir(), "zerolang-skills-"));
  process.env.ZEROLANG_SKILLS_DIR = directory;
  try {
    const result = runCli(["skills", "list"]);
    assert.equal(result.status, 1);
    const report = JSON.parse(result.stdout) as Report;
    assert.equal(report.ok, false);
    assert.equal(report.code, "skills-not-found");
  } finally {
    delete process.env.ZEROLANG_SKILLS_DIR;
  }
});
