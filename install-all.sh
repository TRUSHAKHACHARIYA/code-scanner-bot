#!/usr/bin/env bash
# Install Code Scanner Bot into every repo of a GitHub user.
#   ./install-all.sh                    # dry run: lists what would change
#   ./install-all.sh --apply            # commit the workflow to each repo's default branch
#   ./install-all.sh --apply --include-forks
# Needs: gh CLI logged in with "repo" and "workflow" scopes.
set -euo pipefail

OWNER="TRUSHAKHACHARIYA"
BOT_REPO="code-scanner-bot"
DEST=".github/workflows/code-scanner.yml"
TEMPLATE="$(dirname "$0")/templates/code-scanner.yml"
APPLY=false; FORKS=false
for a in "$@"; do
  case "$a" in --apply) APPLY=true ;; --include-forks) FORKS=true ;; *) echo "unknown arg $a"; exit 2 ;; esac
done

CONTENT_B64=$(base64 -w0 "$TEMPLATE")
added=0; updated=0; same=0; skipped=0

while IFS=$'\t' read -r name fork archived branch; do
  [ "$name" = "$BOT_REPO" ] && continue
  if [ "$archived" = "true" ] || { [ "$fork" = "true" ] && ! $FORKS; }; then
    echo "skip     $name ($( [ "$archived" = true ] && echo archived || echo fork ))"; skipped=$((skipped+1)); continue
  fi
  existing=$(gh api "repos/$OWNER/$name/contents/$DEST?ref=$branch" --jq '.sha + " " + .content' 2>/dev/null || true)
  sha=${existing%% *}
  if [ -n "$existing" ] && [ "$(echo "${existing#* }" | tr -d '\n' | base64 -d 2>/dev/null)" = "$(cat "$TEMPLATE")" ]; then
    echo "ok       $name (already up to date)"; same=$((same+1)); continue
  fi
  action=$([ -n "$existing" ] && echo update || echo add)
  if ! $APPLY; then echo "would-$action $name ($branch)"; continue; fi
  args=(-X PUT "repos/$OWNER/$name/contents/$DEST" -f message="ci: add Code Scanner Bot security scan" \
        -f content="$CONTENT_B64" -f branch="$branch")
  [ -n "$existing" ] && args+=(-f sha="$sha")
  if gh api "${args[@]}" > /dev/null; then
    echo "$action      $name"; [ "$action" = add ] && added=$((added+1)) || updated=$((updated+1))
  else
    echo "FAILED   $name"
  fi
done < <(gh api --paginate "users/$OWNER/repos?type=owner&per_page=100" \
           --jq '.[] | [.name, .fork, .archived, .default_branch] | @tsv')

echo; echo "added=$added updated=$updated unchanged=$same skipped=$skipped (apply=$APPLY)"
