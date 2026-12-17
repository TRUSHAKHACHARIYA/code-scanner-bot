# Block force pushes and deletion of the default branch in every repo you own.
# Windows PowerShell. Needs the GitHub CLI:  winget install --id GitHub.cli
# then:  gh auth login
# usage: powershell -ExecutionPolicy Bypass -File block-force-push.ps1
$owner = gh api user --jq .login
if (-not $owner) { Write-Host "Not logged in. Run: gh auth login"; exit 1 }
$rules = @'
{"name":"Protect default branch","target":"branch","enforcement":"active",
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"non_fast_forward"},{"type":"deletion"}]}
'@
$file = Join-Path $env:TEMP "ruleset.json"
Set-Content -Path $file -Value $rules -Encoding ascii
$ok = 0; $skip = 0; $fail = 0
$repos = gh repo list $owner --limit 500 --source --no-archived --json name --jq '.[].name'
foreach ($r in $repos) {
  $existing = gh api "repos/$owner/$r/rulesets" --jq '.[].name' 2>$null
  if ($existing -contains "Protect default branch") { Write-Host "already  $r"; $skip++; continue }
  $out = gh api -X POST "repos/$owner/$r/rulesets" --input $file 2>&1
  if ($LASTEXITCODE -eq 0) { Write-Host "blocked  $r" -ForegroundColor Green; $ok++ }
  else { Write-Host "FAILED   $r : $($out | Select-Object -First 1)" -ForegroundColor Yellow; $fail++ }
}
Remove-Item $file
Write-Host ""
Write-Host "done: $ok protected, $skip already protected, $fail failed"
if ($fail -gt 0) { Write-Host "Private repos on a free GitHub plan can't use rulesets: make them public or upgrade to GitHub Pro." }
