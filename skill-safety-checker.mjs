#!/usr/bin/env node
// skill-safety-checker: check a Muse / agent skill before you install it.
//
// Usage:
//   node skill-safety-checker.mjs <path-or-github-url> [--json]
//
// Examples:
//   node skill-safety-checker.mjs ./some-skill
//   node skill-safety-checker.mjs https://github.com/owner/repo
//
// Static analysis only. Nothing scanned is ever executed.
// Exit codes: 0 SAFE, 1 CAUTION, 2 DANGER, 64 usage/fetch error.

import { existsSync } from "node:fs";
import { scanDirectory } from "./src/scan.mjs";
import { formatReport, jsonReport, verdictFor } from "./src/report.mjs";
import { parseGitHubUrl, fetchGitHubRepo } from "./src/fetch.mjs";

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const target = args.find((a) => !a.startsWith("--"));
  if (!target || args.includes("--help") || args.includes("-h")) {
    console.log("Usage: node skill-safety-checker.mjs <path-or-github-url> [--json]");
    console.log("Checks an agent skill for red flags before you install it. Static analysis only.");
    process.exit(target ? 0 : 64);
  }

  let scanPath = target;
  let label = target;
  let cleanup = null;

  if (parseGitHubUrl(target) && !existsSync(target)) {
    try {
      const fetched = await fetchGitHubRepo(target);
      scanPath = fetched.path;
      label = fetched.label;
      cleanup = fetched.cleanup;
    } catch (err) {
      console.error(`Failed to fetch ${target}: ${err.message}`);
      process.exit(64);
    }
  } else if (!existsSync(target)) {
    console.error(`Path not found: ${target}`);
    process.exit(64);
  }

  try {
    const result = scanDirectory(scanPath);
    const report = { target: label, ...result };
    if (json) {
      console.log(JSON.stringify(jsonReport(report), null, 2));
    } else {
      console.log(formatReport(report));
    }
    process.exit(verdictFor(result.findings).exitCode);
  } finally {
    if (cleanup) cleanup();
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exit(64);
});
