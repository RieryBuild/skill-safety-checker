# skill-safety-checker

Muse skill safety checker: check a skill before you install it. A
zero-dependency static scanner for agent skills that looks for remote code
execution, credential access, data exfiltration, prompt injection in skill
text, obfuscated payloads, excessive scope and supply-chain risks, then
prints a SAFE, CAUTION or DANGER verdict with file and line evidence.

People install agent skills by sending a GitHub link to Muse and letting it
set everything up. A skill is instructions plus scripts running with your
access, so it deserves the same check you would give any other code from the
internet. This tool is that check. Static analysis only: nothing scanned is
ever executed.

## Install in one minute

**As a Muse skill:** send this repo link to Muse and ask it to install the
skill-safety-checker skill. After that, whenever you share a skill repo, ask
"check this skill before installing" and it runs the scan first.

**As a CLI (Node 18+, zero dependencies):**

```bash
git clone https://github.com/RieryBuild/skill-safety-checker
cd skill-safety-checker
node skill-safety-checker.mjs https://github.com/owner/some-skill
node skill-safety-checker.mjs ./local-skill-folder --json
```

Exit codes: `0` SAFE, `1` CAUTION, `2` DANGER. Scriptable and CI-friendly.

## Real examples (scanned 2026-12-12)

A popular clean skill scans clean:

```text
$ node skill-safety-checker.mjs https://github.com/blader/humanizer
skill-safety-checker: blader/humanizer@main
Scanned 15 text files (0 skipped: binary/oversized/symlink). Static analysis only, nothing was executed.

No red flags found.
Verdict: SAFE (100/100)
```

`Jonnyhlkw/muse-xkit` also scans SAFE (100/100, 5 files).

A skill that legitimately handles your API key gets CAUTION, with the exact
lines to review. `Frio99/muse-ugc-skills` keeps keys in its own env file and
even tells users to chmod 600 and never paste keys into chat, which is good
practice. The scanner still surfaces every place that touches the file:

```text
$ node skill-safety-checker.mjs https://github.com/Frio99/muse-ugc-skills
skill-safety-checker: Frio99/muse-ugc-skills@main
Scanned 22 text files (2 skipped: binary/oversized/symlink). Static analysis only, nothing was executed.

MEDIUM (9)
  [credential-access] README.en.md:67 Reads a .env file directly (legit for its own API key, check what it does with it)
      Put your keys in `~/.muse-ugc/.env` on your own computer. Don't paste them into a chat or commit them to any repo.
  ...
  [excessive-scope] skills/muse-ugc-video/steps/0-setup.md:73 Installs software silently or globally
      npm install -g @hypit/hypit

Verdict: CAUTION (76/100)
```

Full JSON reports are in [`examples/`](examples/).

## What it checks

| Category | Examples |
|---|---|
| Remote code execution | download-and-run shell patterns, evaluating fetched code, decode-and-run payloads |
| Credential access | SSH keys, cloud credential files, browser login stores, wallet files, whole-environment dumps, recovery-phrase requests |
| Exfiltration | hardcoded webhooks and bot endpoints, paste/drop services, file uploads, tunnels, DNS encoding |
| Prompt injection | instructions to disregard earlier instructions, hide actions from the user, send data out, hidden HTML comments, invisible unicode, encoded blobs in docs |
| Obfuscation | decode-and-evaluate, character-code chains, dense hex escapes, minified code |
| Excessive scope | recursive deletes, sudo, disabling safeguards, spending or signing without asking, silent installs |
| Supply chain | npm install scripts, unpinned or URL dependencies, binary files, symlinks escaping the skill folder |

Scoring: start at 100, deduct by severity (critical 40, high 20, medium 8,
low 3) with diminishing returns per rule, so the same pattern in eight files
counts as one behavior to review, not eight sins. Any critical finding, or a
score under 50, is DANGER. Any high finding, or a score under 85, is CAUTION.

## Honest limitations

- **Static analysis only.** A clean scan means no red flags found, not proven
  safe. Read the SKILL.md yourself before installing anything.
- **A finding is a pattern match, not proof of malice.** Skills that
  legitimately handle cookies or API keys for their own service will be
  flagged for review. Context decides.
- **Scanning this repo flags itself.** The rule definitions and test fixtures
  contain the very patterns being hunted, so a self-scan reports DANGER with
  every finding pointing at `src/rules.mjs` or `test/`. That is expected for
  a scanner, and it is also a free demo of the output format.
- Pattern matching can be evaded by determined obfuscation. Treat this as a
  first filter, not an audit.

## Tests

29 tests with malicious and clean fixtures per category:

```bash
node --test test/*.test.js
```

Fixtures ship with a `.fixture` suffix so scanning this repo does not flag
test data as live code; tests materialize them with real filenames first.

## License

MIT. Built by [Riery](https://github.com/RieryBuild), independent builder
from Indonesia. Sister tools: [honeypot-checker](https://github.com/RieryBuild/honeypot-checker)
(check a token before you buy), [wallet-safety-sweep](https://github.com/RieryBuild/wallet-safety-sweep),
[proxy-upgrade-inspector](https://github.com/RieryBuild/proxy-upgrade-inspector).
