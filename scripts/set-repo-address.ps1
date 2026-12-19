# Puts your GitHub name and repository name into the README and the issue-form link, once, after you create the repository.
# Usage (PowerShell, in the repository folder):  .\scripts\set-repo-address.ps1 your-github-name your-repository-name
param([Parameter(Mandatory=$true)][string]$User, [Parameter(Mandatory=$true)][string]$Repo)
$root = Split-Path -Parent $PSScriptRoot
foreach ($f in @('README.md', '.github\ISSUE_TEMPLATE\config.yml')) {
    $p = Join-Path $root $f
    $t = [System.IO.File]::ReadAllText($p)
    $t = $t.Replace('YOUR-USER', $User).Replace('YOUR-REPO', $Repo)
    [System.IO.File]::WriteAllText($p, $t, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Host "Done. Check with: git diff   Then: git commit -am 'Set the repository address'; git push"
