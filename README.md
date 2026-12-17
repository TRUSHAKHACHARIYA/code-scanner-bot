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

## Install for the whole account (TRUSHAKHACHARIYA)

How it works: this repo holds the scanner as a **reusable workflow** (`.github/workflows/scan.yml`).
Each of your repos gets a 15-line caller file (`templates/code-scanner.yml`) that runs it.
Change a rule here and every repo uses the new rule on its next run.

1. **Push this repo** to `github.com/TRUSHAKHACHARIYA/code-scanner-bot` and make it **public**.
   Private repos can only call a reusable workflow from a public repo. The other option is a private bot repo with
   *Settings → Actions → General → Access → "Accessible from repositories owned by the user"*.
2. **Install into every repo** from your computer, with the `gh` CLI logged in (`gh auth login`, scopes `repo` + `workflow`):
   ```bash
   ./install-all.sh            # dry run: shows what would change
   ./install-all.sh --apply    # commits the caller file to each repo's default branch
   ```
   Forks and archived repos are skipped (`--include-forks` adds forks). Re-running it is safe.
3. **Make the scan block merges** (per repo, at least for important ones):
   *Settings → Rules → Rulesets → New branch ruleset* on the default branch:
   - **Require status checks to pass** → add `security / Security scan`
   - **Block force pushes**
4. **Options:** edit the `with:` block in `templates/code-scanner.yml`, then run `./install-all.sh --apply` again:

| Input | Default | Meaning |
|---|---|---|
| `fail_on` | `high` | Lowest severity that fails the check (`critical`, `high`, `medium`, `low`) |
| `auto_restore_on_force_push` | `false` | `true` rolls back force pushes that fail the scan |
| `auto_close_malicious_pr` | `false` | `true` closes PRs judged `malicious` |

**New repos** don't get the bot automatically: run `./install-all.sh --apply` again after you create one.

**Actions minutes:** a scan takes about 3–6 minutes. Public repos are free. Private repos use your free monthly
Actions minutes (2,000 on GitHub Free).

## False positives

Add paths to a `.scannerignore` file (one per line, globs allowed, a trailing `/` means a folder):
```
tests/fixtures/
docs/*.md
```

## Limitations

- Pattern matching and signatures catch known and common malware. They do not prove code is safe, so still review PRs.
- PRs from **forks** get a read-only token: the scan still runs and fails the check, but it can't comment, label or close.
- On a `pull_request`, GitHub runs the caller file *from the PR*, so someone could delete it to skip the scan. A required status check (step 3) still blocks the merge, because the check never reports.
- The rollback skips the restore when someone has pushed again since the force push, so it never overwrites newer work. It can't push to a branch whose protection blocks `github-actions[bot]`.

## Run locally

```bash
python3 scripts/scanner.py heuristics --out heuristics.json   # run inside any repo
python3 scripts/scanner.py report --dir . --md report.md
```
