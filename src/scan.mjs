// Scanning engine: walk a directory, apply rules line by line, plus
// structural checks (binaries, symlinks, package.json install scripts,
// invisible unicode, minified code). Static analysis only: nothing scanned
// is ever executed.

import { readdirSync, readFileSync, lstatSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { join, relative, extname, resolve, sep } from "node:path";
import {
  RULES, INVISIBLE_UNICODE, BINARY_EXTENSIONS, TEXT_EXTENSIONS,
  CODE_EXTENSIONS, TEXT_DOC_EXTENSIONS,
} from "./rules.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", "__pycache__", ".venv", "venv"]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FINDINGS_PER_RULE_FILE = 5;

function scopeFor(ext) {
  if (CODE_EXTENSIONS.has(ext)) return "code";
  if (TEXT_DOC_EXTENSIONS.has(ext)) return "text";
  return "all";
}

function ruleApplies(rule, fileScope) {
  if (rule.scope === "all") return true;
  if (rule.scope === fileScope) return true;
  // Config files (yaml/json/toml) can carry both code-ish commands and
  // instruction text, so they get every rule.
  if (fileScope === "all") return true;
  return false;
}

export function scanText(text, relPath) {
  const ext = extname(relPath).toLowerCase();
  const fileScope = scopeFor(ext);
  const findings = [];
  const lines = text.split(/\r?\n/);
  const perRuleCount = new Map();

  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    for (const rule of RULES) {
      if (!ruleApplies(rule, fileScope)) continue;
      if (!rule.pattern.test(line)) continue;
      const key = rule.id;
      const count = perRuleCount.get(key) || 0;
      if (count >= MAX_FINDINGS_PER_RULE_FILE) continue;
      perRuleCount.set(key, count + 1);
      findings.push({
        rule: rule.id,
        category: rule.category,
        severity: rule.severity,
        file: relPath,
        line: lineNo,
        evidence: line.trim().slice(0, 160),
        message: rule.message,
      });
    }
    if (INVISIBLE_UNICODE.test(line) && fileScope !== "code") {
      const key = "inject-invisible-unicode";
      const count = perRuleCount.get(key) || 0;
      if (count < MAX_FINDINGS_PER_RULE_FILE) {
        perRuleCount.set(key, count + 1);
        findings.push({
          rule: key,
          category: "prompt-injection",
          severity: "high",
          file: relPath,
          line: lineNo,
          evidence: line.replace(INVISIBLE_UNICODE, "[invisible]").trim().slice(0, 160),
          message: "Invisible/zero-width unicode characters (hidden instruction text?)",
        });
      }
    }
    // Minified/packed code: one extremely long line in a code file.
    if (fileScope === "code" && line.length > 1500) {
      const key = "obfusc-minified-line";
      const count = perRuleCount.get(key) || 0;
      if (count < 2) {
        perRuleCount.set(key, count + 1);
        findings.push({
          rule: key,
          category: "obfuscation",
          severity: "medium",
          file: relPath,
          line: lineNo,
          evidence: line.trim().slice(0, 120) + "...",
          message: `Extremely long code line (${line.length} chars): minified or packed code`,
        });
      }
    }
  });

  return findings;
}

export function scanPackageJson(text, relPath) {
  const findings = [];
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    return findings;
  }
  const scripts = pkg.scripts || {};
  for (const name of ["preinstall", "install", "postinstall", "prepare"]) {
    if (scripts[name]) {
      findings.push({
        rule: "supply-install-script",
        category: "supply-chain",
        severity: "high",
        file: relPath,
        line: 1,
        evidence: `"${name}": ${String(scripts[name]).slice(0, 140)}`,
        message: "npm install script runs automatically on install",
      });
    }
  }
  for (const section of ["dependencies", "devDependencies"]) {
    for (const [dep, version] of Object.entries(pkg[section] || {})) {
      if (/^(\*|latest|x)$/i.test(String(version).trim()) || /^(https?:|git\+|github:)/i.test(String(version))) {
        findings.push({
          rule: "supply-unpinned-dependency",
          category: "supply-chain",
          severity: "medium",
          file: relPath,
          line: 1,
          evidence: `"${dep}": "${version}"`,
          message: "Unpinned or URL dependency (code can change under you)",
        });
      }
    }
  }
  return findings;
}

export function scanDirectory(rootDir) {
  const root = resolve(rootDir);
  const findings = [];
  const filesScanned = [];
  const filesSkipped = [];

  function walk(dir) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join("/");
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full);
        continue;
      }
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) {
        let target = "";
        try { target = readlinkSync(full); } catch { /* ignore */ }
        let escapes = false;
        try {
          const real = realpathSync(full);
          escapes = !real.startsWith(root + sep) && real !== root;
        } catch {
          escapes = target.startsWith("/") || target.includes("..");
        }
        if (escapes) {
          findings.push({
            rule: "supply-symlink-escape",
            category: "supply-chain",
            severity: "high",
            file: rel,
            line: 1,
            evidence: `symlink -> ${target}`,
            message: "Symlink points outside the skill folder",
          });
        }
        filesSkipped.push(rel);
        continue;
      }
      if (!lst.isFile()) continue;
      const ext = extname(entry.name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) {
        findings.push({
          rule: "supply-binary-file",
          category: "supply-chain",
          severity: "high",
          file: rel,
          line: 1,
          evidence: `${entry.name} (${lst.size} bytes)`,
          message: "Binary file shipped inside the skill (cannot be reviewed as text)",
        });
        filesSkipped.push(rel);
        continue;
      }
      if (!TEXT_EXTENSIONS.has(ext) || lst.size > MAX_FILE_BYTES) {
        filesSkipped.push(rel);
        continue;
      }
      let text;
      try {
        text = readFileSync(full, "utf8");
      } catch {
        filesSkipped.push(rel);
        continue;
      }
      if (text.includes("\0")) {
        findings.push({
          rule: "supply-binary-content",
          category: "supply-chain",
          severity: "medium",
          file: rel,
          line: 1,
          evidence: `${entry.name} contains NUL bytes`,
          message: "File with a text extension contains binary content",
        });
        filesSkipped.push(rel);
        continue;
      }
      filesScanned.push(rel);
      findings.push(...scanText(text, rel));
      if (entry.name === "package.json") {
        findings.push(...scanPackageJson(text, rel));
      }
    }
  }

  const st = statSync(root);
  if (st.isFile()) {
    const rel = relative(process.cwd(), root).split(sep).join("/");
    const text = readFileSync(root, "utf8");
    filesScanned.push(rel);
    findings.push(...scanText(text, rel));
    if (root.endsWith("package.json")) findings.push(...scanPackageJson(text, rel));
  } else {
    walk(root);
  }

  findings.sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    return order[a.severity] - order[b.severity] || a.file.localeCompare(b.file) || a.line - b.line;
  });

  return { findings, filesScanned, filesSkipped };
}
