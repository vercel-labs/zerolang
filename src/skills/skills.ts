/**
 * `zero skills`: the skill this build ships, printed as the text an agent loads.
 *
 * The text is a file in the repository (`skills/<name>/SKILL.md`), not a copy inside the
 * binary, so the skill a person installs and the text the command prints are one file. The
 * command reads the first skills directory it finds and prints what is there: the markdown
 * by default, or a report with `--json`.
 */
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

/** The one file that makes a directory a skill. */
const SKILL_FILE = "SKILL.md";

/** A flag as the `zero` argument reader parsed it. */
export type SkillFlag = { name: string; value: string | null };

/** What the argument reader hands `skillsCommand`. */
export type SkillsArgs = {
  /** The words after `skills`, before any flag. */
  positionals: readonly string[];
  flags: readonly SkillFlag[];
  json: boolean;
};

/** One skill found on disk. */
export type SkillEntry = {
  name: string;
  description: string;
  dir: string;
};

/** The skills directories that answered, and what they hold. */
export type SkillSet = {
  /** The first directory that holds a skill, or an empty string when none does. */
  directory: string;
  skills: SkillEntry[];
};

type Frontmatter = {
  name: string;
  description: string;
};

/* The module's own URL, fixed at build time. Reading it through a typed constant keeps
 * `scriptc --strict` on the static path. */
const MODULE_URL: string = import.meta.url;

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string, names: readonly string[]): number {
  const report: { ok: boolean; code: string; message: string; available?: string[] } = {
    ok: false,
    code,
    message,
  };
  if (names.length > 0) report.available = names.slice();
  emit(JSON.stringify(report, null, 2));
  return EXIT_REFUSED;
}

function isDirectory(path: string): boolean {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function isFile(path: string): boolean {
  try {
    return lstatSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * Read the name and description from a `SKILL.md` frontmatter block. A file without a
 * `name` is not a skill, so it is skipped rather than served under a guess. A description
 * that continues on an indented line is joined into one line, as YAML would read it.
 */
export function parseFrontmatter(text: string): Frontmatter | null {
  const trimmed: string = text.trimStart();
  if (trimmed.startsWith("---") === false) return null;
  const after: string = trimmed.slice(3);
  const end: number = after.indexOf("\n---");
  if (end < 0) return null;
  let name = "";
  let description = "";
  let continuation = false;
  for (const line of after.slice(0, end).split("\n")) {
    if (line.startsWith("name:")) {
      name = line.slice("name:".length).trim();
      continuation = false;
      continue;
    }
    if (line.startsWith("description:")) {
      description = line.slice("description:".length).trim();
      continuation = true;
      continue;
    }
    if (continuation && (line.startsWith("  ") || line.startsWith("\t"))) {
      const part: string = line.trim();
      description = description === "" ? part : description + " " + part;
      continue;
    }
    continuation = false;
  }
  if (name === "") return null;
  return { name, description };
}

/** Every skill under one directory, in name order. */
export function discoverSkills(directory: string): SkillEntry[] {
  const found: SkillEntry[] = [];
  let names: string[] = [];
  try {
    names = readdirSync(directory);
  } catch {
    return found;
  }
  for (const name of names) {
    const dir: string = join(directory, name);
    if (isDirectory(dir) === false) continue;
    const skillFile: string = join(dir, SKILL_FILE);
    if (isFile(skillFile) === false) continue;
    let text = "";
    try {
      text = readFileSync(skillFile, "utf8");
    } catch {
      continue;
    }
    const front: Frontmatter | null = parseFrontmatter(text);
    if (front === null) continue;
    found.push({ name: front.name, description: front.description, dir });
  }
  found.sort((left: SkillEntry, right: SkillEntry): number => {
    if (left.name < right.name) return -1;
    if (left.name > right.name) return 1;
    return 0;
  });
  return found;
}

/**
 * The repository root that holds the module at `url`, which sits three directories down. A URL
 * escapes a space as `%20` and a Windows path keeps the slash before its drive letter, so the
 * path comes from `fileURLToPath`, which undoes both.
 */
export function moduleRoot(url: string): string {
  return dirname(dirname(dirname(fileURLToPath(url))));
}

/** The directory this module was built from, which is the repository root in a checkout. */
function buildRoot(url: string): string | null {
  try {
    return moduleRoot(url);
  } catch {
    /* A cross-built binary embeds the build machine's URL, which a Windows host cannot turn
     * into a path. That candidate is absent rather than fatal. */
    return null;
  }
}

/**
 * The skills directories to try, nearest first: beside the executable, one level above it
 * (the directory a release installs into), the repository root of a checkout, and
 * `~/.zerolang/skills`. `ZEROLANG_SKILLS_DIR` replaces the list, so a person who names a
 * directory gets that directory or a refusal, never another copy of the skill.
 */
export function skillsDirCandidates(moduleUrl: string = MODULE_URL): string[] {
  const named: string | undefined = process.env.ZEROLANG_SKILLS_DIR;
  if (named !== undefined && named !== "") return [resolve(named)];
  const beside: string = dirname(process.execPath);
  const candidates: string[] = [join(beside, "skills"), join(beside, "..", "skills")];
  const root: string | null = buildRoot(moduleUrl);
  if (root !== null) candidates.push(join(root, "skills"));
  candidates.push(join(homedir(), ".zerolang", "skills"));
  const unique: string[] = [];
  for (const candidate of candidates) {
    const path: string = resolve(candidate);
    if (unique.indexOf(path) < 0) unique.push(path);
  }
  return unique;
}

/** The first candidate that holds a skill, and its skills. */
export function findSkills(candidates: readonly string[]): SkillSet {
  for (const candidate of candidates) {
    const skills: SkillEntry[] = discoverSkills(candidate);
    if (skills.length > 0) return { directory: candidate, skills };
  }
  return { directory: "", skills: [] };
}

function flagValue(args: SkillsArgs, name: string): string | null {
  for (const flag of args.flags) {
    if (flag.name === name) return flag.value;
  }
  return null;
}

function hasFlag(args: SkillsArgs, name: string): boolean {
  for (const flag of args.flags) {
    if (flag.name === name) return true;
  }
  return false;
}

function pad(name: string, width: number): string {
  let out = name;
  while (out.length < width) out = out + " ";
  return out;
}

function readSkill(entry: SkillEntry): string {
  try {
    return readFileSync(join(entry.dir, SKILL_FILE), "utf8");
  } catch {
    return "";
  }
}

function listSkills(args: SkillsArgs, set: SkillSet): number {
  if (args.json) {
    emit(JSON.stringify({
      ok: true,
      command: "skills list",
      directory: set.directory,
      skills: set.skills.map((entry: SkillEntry) => ({
        name: entry.name,
        description: entry.description,
        path: entry.dir,
      })),
    }, null, 2));
    return EXIT_OK;
  }
  let width = 0;
  for (const entry of set.skills) {
    if (entry.name.length > width) width = entry.name.length;
  }
  for (const entry of set.skills) {
    emit("  " + pad(entry.name, width) + "  " + entry.description);
  }
  return EXIT_OK;
}

/** The skill a name picks out, or the names that exist. */
function pick(set: SkillSet, name: string): SkillEntry | null {
  for (const entry of set.skills) {
    if (entry.name === name) return entry;
  }
  return null;
}

function available(set: SkillSet): string[] {
  const names: string[] = [];
  for (const entry of set.skills) names.push(entry.name);
  return names;
}

/**
 * `zero skills [list | get <name> | path [<name>]] [--json]`
 *
 * `list` prints each skill's name and description. `get` prints the `SKILL.md` text, which is
 * the markdown an agent loads, and `path` prints where the text lives. With `--json` each form
 * prints a report instead.
 */
export function skillsCommand(args: SkillsArgs): number {
  const words: readonly string[] = args.positionals;
  const sub: string = words.length > 0 ? (words[0] as string) : "list";
  if (sub !== "list" && sub !== "get" && sub !== "path") {
    return usageError(
      "skills: no subcommand named " + sub + ", the forms are skills, skills get <name>, and skills path [<name>]",
    );
  }
  const named: readonly string[] = words.slice(1);
  const all: boolean = hasFlag(args, "all");

  if (sub === "list" && named.length > 0) {
    return usageError("skills list takes no name, use skills get <name>");
  }
  if (sub === "get" && named.length === 0 && all === false) {
    return usageError("skills get needs a skill name, or --all");
  }
  if (sub === "get" && named.length > 0 && all) {
    return usageError("skills get takes a name or --all, not both");
  }
  if (sub === "path" && named.length > 1) {
    return usageError("skills path takes at most one skill name");
  }
  if (sub === "path" && all) {
    return usageError("skills path takes no --all, use skills get --all");
  }

  const set: SkillSet = findSkills(skillsDirCandidates());
  if (set.directory === "") {
    return refuse(
      "skills-not-found",
      "no skills directory holds a SKILL.md, set ZEROLANG_SKILLS_DIR to the directory that does",
      [],
    );
  }

  if (sub === "list") {
    return listSkills(args, set);
  }

  if (sub === "path" && named.length === 0) {
    if (args.json) {
      emit(JSON.stringify({ ok: true, command: "skills path", directories: [set.directory] }, null, 2));
    } else {
      emit(set.directory);
    }
    return EXIT_OK;
  }

  const targets: SkillEntry[] = [];
  if (sub === "get" && all) {
    for (const entry of set.skills) targets.push(entry);
  } else {
    const name: string = named[0] as string;
    const entry: SkillEntry | null = pick(set, name);
    if (entry === null) {
      return refuse("skill-unknown", "no skill named " + name, available(set));
    }
    targets.push(entry);
  }

  if (sub === "path") {
    const entry: SkillEntry = targets[0] as SkillEntry;
    if (args.json) {
      emit(JSON.stringify({
        ok: true,
        command: "skills path",
        skills: [{ name: entry.name, path: entry.dir }],
      }, null, 2));
    } else {
      emit(entry.dir);
    }
    return EXIT_OK;
  }

  if (args.json) {
    const items: { name: string; content: string }[] = [];
    for (const entry of targets) {
      items.push({ name: entry.name, content: readSkill(entry) });
    }
    emit(JSON.stringify({ ok: true, command: "skills get", skills: items }, null, 2));
    return EXIT_OK;
  }
  for (let index = 0; index < targets.length; index += 1) {
    if (index > 0) emit("\n---\n");
    const content: string = readSkill(targets[index] as SkillEntry);
    if (content.endsWith("\n")) {
      process.stdout.write(content);
    } else if (content !== "") {
      emit(content);
    }
  }
  return EXIT_OK;
}
