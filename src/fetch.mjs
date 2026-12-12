// Fetch a GitHub repo into a temp dir for scanning.
// Uses the codeload tarball (no git needed), falls back to git clone.
// The downloaded code is only read as text, never executed.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function parseGitHubUrl(input) {
  const m = String(input).match(
    /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([\w./-]+))?\/?$/
  );
  if (!m) return null;
  return { owner: m[1], repo: m[2], ref: m[3] || null };
}

async function defaultBranch(owner, repo) {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
    headers: { "user-agent": "skill-safety-checker", accept: "application/vnd.github+json" },
  });
  if (!res.ok) throw new Error(`GitHub API ${res.status} for ${owner}/${repo}`);
  const body = await res.json();
  return body.default_branch || "main";
}

export async function fetchGitHubRepo(input) {
  const parsed = parseGitHubUrl(input);
  if (!parsed) throw new Error(`Not a GitHub repo URL: ${input}`);
  const { owner, repo } = parsed;
  const ref = parsed.ref || (await defaultBranch(owner, repo));
  const dir = mkdtempSync(join(tmpdir(), "skill-safety-"));
  const tarPath = join(dir, "repo.tar.gz");
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/refs/heads/${ref}`;
  try {
    const res = await fetch(url, { headers: { "user-agent": "skill-safety-checker" } });
    if (!res.ok) throw new Error(`tarball download ${res.status}`);
    const buf = Buffer.from(await res.arrayBuffer());
    writeFileSync(tarPath, buf);
    execFileSync("tar", ["-xzf", tarPath, "-C", dir], { stdio: "pipe" });
    const entries = readdirSync(dir).filter((e) => e !== "repo.tar.gz");
    if (entries.length !== 1) throw new Error("unexpected tarball layout");
    return {
      path: join(dir, entries[0]),
      label: `${owner}/${repo}@${ref}`,
      cleanup: () => rmSync(dir, { recursive: true, force: true }),
    };
  } catch (err) {
    // Fallback: shallow git clone.
    try {
      const dest = join(dir, "clone");
      execFileSync("git", ["clone", "--depth", "1", "--branch", ref,
        `https://github.com/${owner}/${repo}.git`, dest], { stdio: "pipe" });
      return {
        path: dest,
        label: `${owner}/${repo}@${ref}`,
        cleanup: () => rmSync(dir, { recursive: true, force: true }),
      };
    } catch {
      rmSync(dir, { recursive: true, force: true });
      throw err;
    }
  }
}
