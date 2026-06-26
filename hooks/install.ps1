# Copies hooks/pre-commit (and pre-push) into .git/hooks so Git will run them.
$ErrorActionPreference = "Stop"

$repoRoot = (git rev-parse --show-toplevel 2>$null)
if (-not $repoRoot) {
    Write-Error "Not inside a git repository. Run this from within the secret-guard repo."
    exit 1
}

$hooksDir = Join-Path $repoRoot ".git/hooks"
if (-not (Test-Path $hooksDir)) {
    New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null
}

foreach ($hookName in @("pre-commit", "pre-push")) {
    $source = Join-Path $PSScriptRoot $hookName
    $destination = Join-Path $hooksDir $hookName
    Copy-Item -Path $source -Destination $destination -Force
    Write-Host "Installed $hookName -> $destination"
}

Write-Host "`nDone. SecretGuard hooks are now active for this repository."
