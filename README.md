# Code Scanner Bot

A GitHub Actions bot that scans every **push**, **force push** and **pull request**
for malware, backdoors, leaked secrets, vulnerable dependencies and insecure code,
and then **acts on what it finds**.

## What it scans

| Scanner | Finds | Scope |
|---|---|---|
| Malware heuristics (`scripts/scanner.py`) | reverse shells, `curl \| sh`, `eval(base64…)`, PHP webshells, crypto miners, Discord/Telegram exfiltration, credential theft (`~/.ssh`, browser passwords), `rm -rf /`, fork bombs, persistence (cron/bashrc/systemd), malicious npm `postinstall` / `setup.py`, dangerous GitHub workflows, hidden Unicode (Trojan Source), committed executables, large encoded blobs | changed files (full repo on force push) |
| ClamAV | known malware signatures (viruses, trojans, webshells) | whole working tree |
| Gitleaks | API keys, tokens, passwords in commits | new commits (full history on force push) |
| Trivy | vulnerable dependencies (CVEs), IaC misconfiguration, secrets | whole repo |
| Semgrep | insecure code (SQL injection, XSS, command injection, …) | whole repo |

## What it does

| Event | Action |
|---|---|
| Any push / PR | Report in the job summary, plus an artifact with every result in JSON |
| Findings at or above the threshold | **Check fails.** If you make it a required check, the PR can't be merged |
| Pull request | Posts and keeps updating one comment with the report, and adds the label `security:pass` / `security:fail` / `security:malicious` |
| PR with malware (`malicious`) | Closes the PR automatically *(opt-in)* |
| **Force push** | Always opens a **security-alert issue** naming who pushed, the old and new commits, and the commands to restore |
| Force push whose code fails the scan | **Rolls the branch back** to its pre-force-push commit *(opt-in)* |
| Push with malware to any branch | Opens a security-alert issue |

**Verdicts:** `malicious` means at least one critical finding (malware signature, reverse shell, miner, webshell…). `fail` means at least one finding at or above `SCAN_FAIL_ON`. Anything else is `pass`.

## Install

1. Copy `.github/workflows/security-scan.yml` and `scripts/scanner.py` into your repo and push.
2. **Settings → Branches → Branch protection** (or Rulesets) for `main`:
   - Require status check **"Security scan"** to pass
   - Block force pushes, or allow them only for admins (the bot still alerts and rolls back on other branches)
3. *(Optional)* **Settings → Secrets and variables → Actions → Variables**:

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_FAIL_ON` | `high` | Lowest severity that fails the check (`critical`, `high`, `medium`, `low`) |
| `AUTO_RESTORE_ON_FORCE_PUSH` | off | `true` rolls back force pushes that fail the scan |
| `AUTO_CLOSE_MALICIOUS_PR` | off | `true` closes PRs judged `malicious` |

4. Add a `CODEOWNERS` entry so nobody can quietly turn the bot off in a PR:
   ```
   /.github/workflows/  @your-org/security
   /scripts/scanner.py  @your-org/security
   ```

## False positives

Add paths to a `.scannerignore` file (one per line, globs allowed, a trailing `/` means a folder):
```
tests/fixtures/
docs/*.md
```

## Limitations

- Pattern matching and signatures catch known and common malware. They do not prove code is safe, so still review PRs.
- PRs from **forks** get a read-only token: the scan still runs and fails the check, but it can't comment, label or close.
- On a `pull_request`, GitHub runs the workflow file *from the PR*, so someone could edit it to skip the scan. CODEOWNERS plus required reviews (step 4) prevents this.
- The rollback skips the restore when someone has pushed again since the force push, so it never overwrites newer work. It can't push to a branch whose protection blocks `github-actions[bot]`.

## Run locally

```bash
python3 scripts/scanner.py heuristics --out heuristics.json
python3 scripts/scanner.py report --dir . --md report.md
```
