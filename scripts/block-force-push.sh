#!/usr/bin/env bash
# Block force pushes and deletion of the default branch in every repo you own.
# Run on your own (clean) computer after: gh auth login
# usage: bash scripts/block-force-push.sh [OWNER]
set -uo pipefail
OWNER="${1:-$(gh api user --jq .login)}"
RULES='{"name":"Protect default branch","target":"branch","enforcement":"active",
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"non_fast_forward"},{"type":"deletion"}]}'
ok=0; skip=0; fail=0
for r in $(gh repo list "$OWNER" --limit 500 --source --no-archived --json name --jq '.[].name'); do
  if gh api "repos/$OWNER/$r/rulesets" --jq '.[].name' 2>/dev/null | grep -qx "Protect default branch"; then
    echo "already  $r"; skip=$((skip+1)); continue
  fi
  if out=$(echo "$RULES" | gh api -X POST "repos/$OWNER/$r/rulesets" --input - 2>&1); then
    echo "blocked  $r"; ok=$((ok+1))
  else
    echo "FAILED   $r: $(echo "$out" | head -1)"; fail=$((fail+1))
  fi
done
echo; echo "done: $ok protected, $skip already protected, $fail failed"
[ "$fail" -gt 0 ] && echo "Private repos on a free GitHub plan can't use rulesets: make them public or upgrade to GitHub Pro."
