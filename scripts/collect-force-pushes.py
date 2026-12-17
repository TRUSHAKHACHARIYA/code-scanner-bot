#!/usr/bin/env python3
"""Collect every force push across an account's repos into a CSV for the dashboard.

Uses GitHub's repository activity API (activity_type=force_push), then for each push:
the new head commit (author, committer, signature), how many commits were overwritten,
and what Code Scanner Bot did (scan result, alert issue).

  python3 scripts/collect-force-pushes.py OWNER repos.txt out.csv
Needs the gh CLI logged in with read access to the repos.
"""
import csv
import json
import subprocess
import sys

OWNER, REPO_LIST, OUT = sys.argv[1], sys.argv[2], sys.argv[3]


def gh(path, paginate=False):
    cmd = ["gh", "api", path] + (["--paginate", "--slurp"] if paginate else [])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return None
    data = json.loads(r.stdout or "null")
    if paginate and isinstance(data, list):  # --slurp wraps pages in a list
        data = [x for page in data for x in (page if isinstance(page, list) else [page])]
    return data


rows = []
repos = [l.strip() for l in open(REPO_LIST) if l.strip()]
for name in repos:
    full = f"{OWNER}/{name}"
    acts = gh(f"repos/{full}/activity?activity_type=force_push&per_page=100", paginate=True) or []
    if not acts:
        continue
    issues = gh(f"repos/{full}/issues?state=all&per_page=100") or []
    alerts = [i for i in issues if "Force push" in (i.get("title") or "") or "Malicious code" in (i.get("title") or "")]
    for a in acts:
        before, after = a.get("before", ""), a.get("after", "")
        branch = (a.get("ref") or "").removeprefix("refs/heads/")
        actor = a.get("actor") or {}
        c = gh(f"repos/{full}/commits/{after}") or {}
        commit = c.get("commit") or {}
        ver = commit.get("verification") or {}
        # behind_by = commits that were on the branch before and are gone now
        cmp = gh(f"repos/{full}/compare/{before}...{after}") or {}
        runs = gh(f"repos/{full}/actions/runs?head_sha={after}&per_page=20") or {}
        scan = next((r for r in runs.get("workflow_runs", []) if r.get("name") == "Code Scanner Bot"), None)
        alert = next((i for i in alerts if after in (i.get("body") or "")), None)
        sig = "unsigned"
        if ver.get("signature"):
            kind = "SSH" if "SSH SIGNATURE" in ver["signature"] else "GPG"
            sig = f"{kind}, {'verified' if ver.get('verified') else 'NOT verified (' + str(ver.get('reason')) + ')'}"
        rows.append({
            "repo": name,
            "branch": branch,
            "pushed_at": a.get("timestamp", ""),
            "pushed_by": actor.get("login", ""),
            "pusher_type": actor.get("type", ""),
            "before": before[:8],
            "after": after[:8],
            "commits_overwritten": cmp.get("behind_by", ""),
            "commits_added": cmp.get("ahead_by", ""),
            "commit_author": (commit.get("author") or {}).get("name", ""),
            "commit_author_email": (commit.get("author") or {}).get("email", ""),
            "committer": (commit.get("committer") or {}).get("name", ""),
            "signature": sig if commit else "commit no longer exists",
            "commit_message": (commit.get("message") or "").split("\n")[0][:100],
            "scan_result": (scan.get("conclusion") or scan.get("status")) if scan else "not scanned (before bot)",
            "alert_issue": f"#{alert['number']}" if alert else "",
            "compare_url": f"https://github.com/{full}/compare/{before[:12]}...{after[:12]}",
        })
    print(f"{name}: {len(acts)} force pushes", file=sys.stderr)

rows.sort(key=lambda r: r["pushed_at"], reverse=True)
fields = list(rows[0].keys()) if rows else ["repo"]
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)
print(f"{len(rows)} force pushes written to {OUT}", file=sys.stderr)
