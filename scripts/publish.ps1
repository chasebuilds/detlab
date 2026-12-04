<#
Publish detlab to GitHub in one step. Run this only when you mean to publish.

  .\scripts\publish.ps1                       # public repo chasebuilds/detlab
  .\scripts\publish.ps1 -Visibility private   # private first, flip later

It refuses to run if a .git folder exists, runs the test suite first, and stops
(without changing any git config) if git has no author name and email. Pass
-Name and -Email to use them for this repository only.
#>
param(
    [string]$Owner = "chasebuilds",
    [string]$Repo = "detlab",
    [ValidateSet("public", "private")][string]$Visibility = "public",
    [string]$Name,
    [string]$Email
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (Test-Path .git) { throw "A .git folder already exists here; publish by hand." }

Write-Host "Running tests..."
py -3.14 -m unittest discover -s tests -t .
if ($LASTEXITCODE -ne 0) { throw "Tests failed; not publishing." }
py -3.14 -m detlab lint --strict
if ($LASTEXITCODE -ne 0) { throw "Rule lint failed; not publishing." }

$haveName = (git config user.name) -or $Name
$haveEmail = (git config user.email) -or $Email
if (-not ($haveName -and $haveEmail)) {
    throw "git has no author identity. Re-run with -Name 'Your Name' -Email 'you@users.noreply.github.com' (applies to this repo only)."
}

git init -b main | Out-Null
if ($Name) { git config user.name $Name }
if ($Email) { git config user.email $Email }
git add -A
git status --short
git commit -q -m "detlab: Windows detection-engineering lab" -m "Benign ATT&CK simulations traced with a Win32 job object (no admin, no Sysmon), a from-scratch Sigma engine, coverage/false-positive/variant scoring, glass HTML report, CI." -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
gh repo create "$Owner/$Repo" "--$Visibility" --source . --push --description "Windows detection-engineering lab: benign ATT&CK simulations, admin-free telemetry, a from-scratch Sigma engine, coverage scoring"
Write-Host "Published: https://github.com/$Owner/$Repo"
