# Parses this project's PowerShell files with the PowerShell that runs this script and fails on a syntax error.
# CI runs it with Windows PowerShell 5.1 (what the helper scripts really run in on a person's PC) and with PowerShell 7.
$root = Split-Path -Parent $PSScriptRoot
$files = @('internal/platform/winlib.ps1', 'internal/platform/windriver.ps1', 'tools/pc-test-kit/Network-Doctor-PC-Test.ps1', 'scripts/parse-check.ps1')
$bad = 0
foreach ($f in $files) {
    $errs = $null
    $tok = $null
    $path = Join-Path $root $f
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tok, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        $bad++
        foreach ($e in $errs) { Write-Host ('{0}:{1}: {2}' -f $f, $e.Extent.StartLineNumber, $e.Message) }
    } else {
        Write-Host ('ok  ' + $f)
    }
}
if ($bad -gt 0) { exit 1 }
