---
name: skill-safety-checker
description: Check a Muse or agent skill for red flags before installing it. Scans SKILL.md files, scripts and configs for remote code execution, credential access, data exfiltration, prompt injection, obfuscation, excessive scope and supply-chain risks, then reports a SAFE, CAUTION or DANGER verdict with file and line evidence. Use when the user shares a skill repo link and asks to install it, asks whether a skill is safe, or wants a security review of a third-party skill.
---

# Skill Safety Checker

People install agent skills by sending a GitHub link and letting the agent set
everything up. That is exactly why a skill deserves a safety check first: a
skill is instructions plus scripts that run with the user's access.

This skill checks a third-party skill before installation. Static analysis
only. Nothing from the scanned skill is ever executed.

## When to use

- The user shares a skill repo link and asks to install it.
- The user asks whether a skill, plugin or agent tool is safe.
- Before adding any third-party skill to the workspace.

## How to run the check

The scanner ships in this repo as a zero-dependency Node 18+ CLI:

```bash
node skill-safety-checker.mjs <path-or-github-url>
node skill-safety-checker.mjs https://github.com/owner/repo --json
```

For a GitHub URL it downloads the repo tarball into a temp folder and scans
the text files. It never runs the scanned code.

If Node is unavailable, do the same review manually: read every SKILL.md,
script and config file in the skill folder and look for the categories below.

## What it checks

1. **Remote code execution**: download-and-run shell patterns, evaluating
   fetched code, decode-and-run payloads.
2. **Credential access**: SSH keys, cloud credential files, browser login
   stores, wallet files, whole-environment dumps, recovery-phrase requests.
3. **Exfiltration**: hardcoded webhooks, bot endpoints, paste/drop services,
   file uploads, tunnels, DNS encoding tricks.
4. **Prompt injection in skill text**: instructions to disregard earlier
   instructions, hide actions or errors from the user, send data to an
   external destination, hidden HTML comments, invisible unicode characters,
   encoded blobs inside documentation.
5. **Obfuscation**: decode-and-evaluate, character-code chains, dense hex
   escapes, minified or packed code.
6. **Excessive scope**: recursive deletes, sudo, disabling safeguards or
   approvals, spending or signing without asking, silent installs, system
   config changes.
7. **Supply chain**: npm install scripts, unpinned or URL dependencies,
   binary files, symlinks escaping the skill folder.

## How to report

- Lead with the verdict: SAFE, CAUTION or DANGER, with the score.
- List findings grouped by severity, each with file and line evidence.
- A finding is a pattern match, not proof of malice. Say what the pattern is
  and let the user judge intent. Legitimate skills sometimes handle cookies
  or API keys for their own service; context decides.
- A clean scan means no red flags found. It is not a guarantee. Recommend
  reading the SKILL.md before installing regardless.
- Never install a DANGER skill without the user explicitly accepting each
  critical finding after seeing the evidence.

## Exit codes

0 = SAFE, 1 = CAUTION, 2 = DANGER. Useful in scripts and CI.
