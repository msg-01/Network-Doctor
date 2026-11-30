# Tests of the Windows collector library (winlib.ps1) that need no Windows: the Security-log query is replaced by a fake.
# Run by `go test` (platform package) when PowerShell is available, and by CI (Windows PowerShell 5.1 and PowerShell 7).
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'winlib.ps1')
$failed = 0
function Check($name, $ok) { if ($ok) { Write-Host "PASS  $name" } else { Write-Host "FAIL  $name"; $script:failed++ } }

function FakeEvent($id, $user, $ip, $age) {
    $xml = "<Event><EventData><Data Name='TargetUserName'>$user</Data><Data Name='TargetDomainName'>PC</Data><Data Name='IpAddress'>$ip</Data><Data Name='LogonType'>3</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='WorkstationName'>PHONE</Data><Data Name='AuthenticationPackageName'>NTLM</Data></EventData></Event>"
    $body = { $xml }.GetNewClosure()      # the text travels inside the closure: no quoting problems
    $e = [pscustomobject]@{ Id = $id; TimeCreated = [datetime]'2026-01-01'; Age = $age }
    $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value $body -PassThru
}

# --- a fake log: day 0 is buried in machine-account noise, the real logons are on day 0 (2) and day 5 (60)
$script:calls = @()
function Get-LogonEventSlice {
    param([int64]$NewerThanMs, [int64]$OlderThanMs, [int]$Max)
    $script:calls += ,@($NewerThanMs, $OlderThanMs, $Max)
    $day = [int]($NewerThanMs / 86400000)
    $list = @()
    if ($day -eq 0) {
        1..3000 | ForEach-Object { $list += FakeEvent 4624 'PC$' '192.168.1.14' 0 }
        1..2 | ForEach-Object { $list += FakeEvent 4624 'mike' '192.168.1.20' 0 }
    }
    if ($day -eq 5) { 1..60 | ForEach-Object { $list += FakeEvent 4624 'sara' '192.168.1.30' 5 } }
    $list | Select-Object -First $Max
}

$rows = @(Get-LogonEvents -Days 30 -Max 50)
Check 'noise on one day does not hide the real logons of other days (50 real rows)' ($rows.Count -eq 50)
Check 'newest first: the two logons of day 0, then day 5' (($rows[0].User -like '*mike') -and ($rows[1].User -like '*mike') -and ($rows[2].User -like '*sara'))
Check 'it stops asking for older days once enough rows were found (6 slices, not 30)' ($script:calls.Count -eq 6)
Check 'the first slice is "now .. one day ago" and uses the per-day limit' (($script:calls[0][0] -eq 0) -and ($script:calls[0][1] -eq 86400000) -and ($script:calls[0][2] -eq 5000))

$script:calls = @()
$rows = @(Get-LogonEvents -Days 1 -Max 800)
Check 'Days=1 asks for exactly one slice' ($script:calls.Count -eq 1)
Check 'machine accounts are dropped, the two real logons stay' ($rows.Count -eq 2)

# --- failures are never treated as noise, even without an address
function Get-LogonEventSlice { param([int64]$NewerThanMs, [int64]$OlderThanMs, [int]$Max) @((FakeEvent 4625 'mike' '-' 0), (FakeEvent 4624 'ANONYMOUS LOGON' '192.168.1.40' 0), (FakeEvent 4624 'Guest' '192.168.1.41' 0)) }
$rows = @(Get-LogonEvents -Days 1)
Check 'a failed logon is kept (with its reason)' ((@($rows | Where-Object { $_.Result -eq 'FAILED' }).Count -eq 1) -and ($rows[0].Reason -eq 'wrong password'))
Check 'ANONYMOUS LOGON is dropped, Guest is kept and explained' ((@($rows | Where-Object { $_.User -like '*ANONYMOUS*' }).Count -eq 0) -and (@($rows | Where-Object { $_.Reason -like 'Guest login*' }).Count -eq 1))
Check 'the user is shown as DOMAIN\name' ($rows[0].User -eq 'PC\mike')

# --- the library no longer carries the old stand-alone tool
Check 'the old WinForms tool and the old findings engine are gone' (-not (Get-Command Start-SmbDoctorUi -ErrorAction SilentlyContinue) -and -not (Get-Command Get-Findings -ErrorAction SilentlyContinue))
Check 'the data collector entry point and the fix helper are still there' ((Get-Command Get-DiagnosticContext -ErrorAction SilentlyContinue) -and (Get-Command Enable-SmbFirewallRule -ErrorAction SilentlyContinue))
exit $failed
