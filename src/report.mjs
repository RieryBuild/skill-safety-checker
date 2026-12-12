// Verdict scoring and report formatting.

import { SEVERITY_WEIGHT } from "./rules.mjs";

export function verdictFor(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  // Diminishing returns per rule: the same pattern in 8 files is one
  // behavior to review, not 8 separate sins. First hit full weight,
  // repeats quarter weight, per-rule deduction capped at 2x weight.
  const perRule = new Map();
  findings.forEach((f, i) => {
    const key = f.rule || `anon-${i}`;
    if (!perRule.has(key)) perRule.set(key, { severity: f.severity, n: 0 });
    perRule.get(key).n += 1;
  });
  let score = 100;
  for (const { severity, n } of perRule.values()) {
    const w = SEVERITY_WEIGHT[severity] || 0;
    score -= Math.min(w * (1 + 0.25 * (n - 1)), w * 2);
  }
  score = Math.max(0, Math.round(score));
  let verdict = "SAFE";
  if (counts.critical > 0 || score < 50) verdict = "DANGER";
  else if (counts.high > 0 || score < 85) verdict = "CAUTION";
  const exitCode = verdict === "SAFE" ? 0 : verdict === "CAUTION" ? 1 : 2;
  return { verdict, score, counts, exitCode };
}

export function formatReport({ target, findings, filesScanned, filesSkipped }) {
  const { verdict, score, counts } = verdictFor(findings);
  const lines = [];
  lines.push(`skill-safety-checker: ${target}`);
  lines.push(`Scanned ${filesScanned.length} text files (${filesSkipped.length} skipped: binary/oversized/symlink). Static analysis only, nothing was executed.`);
  lines.push("");
  if (findings.length === 0) {
    lines.push("No red flags found.");
  } else {
    let currentSev = null;
    for (const f of findings) {
      if (f.severity !== currentSev) {
        currentSev = f.severity;
        lines.push(`${currentSev.toUpperCase()} (${counts[currentSev]})`);
      }
      lines.push(`  [${f.category}] ${f.file}:${f.line} ${f.message}`);
      lines.push(`      ${f.evidence}`);
    }
    lines.push("");
  }
  lines.push(`Verdict: ${verdict} (${score}/100)`);
  if (verdict === "SAFE") {
    lines.push("No red flags found. That is not a guarantee: read the SKILL.md yourself before installing.");
  } else if (verdict === "CAUTION") {
    lines.push("Read every finding above before installing. Some may be legitimate for what the skill does.");
  } else {
    lines.push("Do not install until every critical/high finding is explained by the author.");
  }
  return lines.join("\n");
}

export function jsonReport({ target, findings, filesScanned, filesSkipped }) {
  const { verdict, score, counts, exitCode } = verdictFor(findings);
  return {
    tool: "skill-safety-checker",
    target,
    verdict,
    score,
    exitCode,
    counts,
    filesScanned: filesScanned.length,
    filesSkipped: filesSkipped.length,
    findings,
    note: "Static analysis only. A clean scan means no red flags found, not proven safe.",
  };
}
