# Unit tests for the CORE and CHECKS layers of SMB-Doctor.ps1 (no Windows, no admin rights needed).
# Run:  powershell -File .\SMB-Doctor.Tests.ps1      (or pwsh)
. (Join-Path $PSScriptRoot 'SMB-Doctor.ps1')
$ErrorActionPreference = 'Stop'
$script:pass = 0; $script:fail = 0

function Assert-Equal {
    param([string]$Name, $Expected, $Actual)
    if ("$Expected" -eq "$Actual") { $script:pass++ }
    else { $script:fail++; Write-Host "FAIL: $Name`n   expected [$Expected]`n   got      [$Actual]" -ForegroundColor Red }
}
function Assert-True { param([string]$Name, $Cond) Assert-Equal $Name 'True' ([bool]$Cond) }

# ---------------------------------------------------------------- access levels
Assert-Equal 'full control'       3 (Get-LevelFromMask 2032127)
Assert-Equal 'modify'             2 (Get-LevelFromMask 1245631)
Assert-Equal 'read and execute'   1 (Get-LevelFromMask 1179817)
Assert-Equal 'nothing'            0 (Get-LevelFromMask 0)
Assert-Equal 'generic read|exec (signed int from Get-Acl)' 1 (Get-LevelFromMask (ConvertTo-RightsMask (-1610612736)))
Assert-Equal 'generic all'        3 (Get-LevelFromMask (ConvertTo-RightsMask 268435456))

$user = 'S-1-5-21-1-2-3-1001'
$tok = @($user, 'S-1-1-0', 'S-1-5-2', 'S-1-5-11')
$aceUserModify = [pscustomobject]@{ Sid = $user; Type = 'Allow'; Mask = [int64]1245631; InheritOnly = $false }
$aceEveryoneRead = [pscustomobject]@{ Sid = 'S-1-1-0'; Type = 'Allow'; Mask = [int64]1179817; InheritOnly = $false }
$aceInheritOnly = [pscustomobject]@{ Sid = $user; Type = 'Allow'; Mask = [int64]2032127; InheritOnly = $true }
$aceDenyWrite = [pscustomobject]@{ Sid = $user; Type = 'Deny'; Mask = [int64]342; InheritOnly = $false }   # create files/folders, EA, attrs, delete children
Assert-Equal 'ntfs: user modify + everyone read -> change' 2 (Get-NtfsLevel $tok @($aceUserModify, $aceEveryoneRead))
Assert-Equal 'ntfs: inherit-only ace is ignored'            1 (Get-NtfsLevel $tok @($aceEveryoneRead, $aceInheritOnly))
Assert-Equal 'ntfs: deny write removes change'              1 (Get-NtfsLevel $tok @($aceUserModify, $aceDenyWrite))
Assert-Equal 'ntfs: ace for someone else does not apply'    0 (Get-NtfsLevel @('S-1-5-21-9-9-9-500') @($aceUserModify))

$shAll = [pscustomobject]@{ Sid = 'S-1-1-0'; Type = 'Allow'; Right = 'Full' }
$shRead = [pscustomobject]@{ Sid = $user; Type = 'Allow'; Right = 'Read' }
$shDeny = [pscustomobject]@{ Sid = $user; Type = 'Deny'; Right = 'Full' }
Assert-Equal 'share: everyone full'  3 (Get-ShareLevel $tok @($shAll))
Assert-Equal 'share: highest allow wins' 3 (Get-ShareLevel $tok @($shRead, $shAll))
Assert-Equal 'share: deny wins'      0 (Get-ShareLevel $tok @($shAll, $shDeny))

$groups = @{ 'S-1-5-32-545' = @('S-1-5-11', 'S-1-5-4'); 'S-1-5-32-544' = @('S-1-5-21-1-2-3-500'); 'S-1-5-32-555' = @('S-1-5-32-545') }
$exp = Expand-TokenSids -Seed $tok -GroupMembers $groups
Assert-True 'groups: Users reached via Authenticated Users' ($exp -contains 'S-1-5-32-545')
Assert-True 'groups: nested group reached'                  ($exp -contains 'S-1-5-32-555')
Assert-True 'groups: Administrators NOT granted'            (-not ($exp -contains 'S-1-5-32-544'))

# ---------------------------------------------------------------- small helpers
Assert-True 'subnet: same /24'      (Test-InSubnet '192.168.1.6' '192.168.1.5' 24)
Assert-True 'subnet: different /24' (-not (Test-InSubnet '192.168.2.6' '192.168.1.5' 24))
Assert-True 'subnet: same /16'      (Test-InSubnet '192.168.2.6' '192.168.1.5' 16)
Assert-True 'mac: private (A2..)'   (Test-RandomizedMac 'A2-BB-CC-DD-EE-FF')
Assert-True 'mac: private (DA:..)'  (Test-RandomizedMac 'DA:11:22:33:44:55')
Assert-True 'mac: real (3C..)'      (-not (Test-RandomizedMac '3C-52-82-11-22-33'))
Assert-Equal 'logon code: wrong password' 'wrong password' (Get-LogonFailureText '0xc000006d' '0xc000006a')
Assert-Equal 'logon code: unknown'        'failure code 0xc0001234' (Get-LogonFailureText '0xC0001234' '')
Assert-True  'rule covers: enabled Public rule' (Test-RuleCoversProfile ([pscustomobject]@{ Enabled = $true; Action = 'Allow'; Profile = 'Public' }) 'Public')
Assert-True  'rule covers: Domain rule does not cover Public' (-not (Test-RuleCoversProfile ([pscustomobject]@{ Enabled = $true; Action = 'Allow'; Profile = 'Domain' }) 'Public'))
Assert-True  'rule covers: disabled rule does not cover' (-not (Test-RuleCoversProfile ([pscustomobject]@{ Enabled = $false; Action = 'Allow'; Profile = 'Any' }) 'Private'))
Assert-True  'rule covers: DomainAuthenticated maps to Domain' (Test-RuleCoversProfile ([pscustomobject]@{ Enabled = $true; Action = 'Allow'; Profile = 'Private, Domain' }) 'DomainAuthenticated')

# ---------------------------------------------------------------- WFP parsing
$filtersXml = @'
<?xml version="1.0" encoding="UTF-8"?>
<wfpdiag><filters>
<item><displayData><name>"Windows Networking In Public" rule, result=Deny</name></displayData><providerKey>{P-AVG}</providerKey><layerKey>{e1cd9fe7-f4b5-4273-96c0-592e487b8650}</layerKey><action><type>FWP_ACTION_CALLOUT_TERMINATING</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_LOCAL_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>445</uint16></conditionValue></item></filterCondition><filterId>101</filterId></item>
<item><displayData><name>"Windows Networking In" rule, result=Allow_Once</name></displayData><providerKey>{P-AVG}</providerKey><layerKey>{e1cd9fe7-f4b5-4273-96c0-592e487b8650}</layerKey><action><type>FWP_ACTION_CALLOUT_TERMINATING</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_LOCAL_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>445</uint16></conditionValue></item></filterCondition><filterId>102</filterId></item>
<item><displayData><name>codex_wfp_smb_445_v4</name></displayData><providerKey>{P-CODEX}</providerKey><layerKey>{c38d57d1-05a7-4c33-904f-7fbceee60e82}</layerKey><action><type>FWP_ACTION_BLOCK</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_REMOTE_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>445</uint16></conditionValue></item></filterCondition><filterId>103</filterId></item>
<item><displayData><name>Block inbound</name></displayData><providerKey>{P-MS}</providerKey><layerKey>{e1cd9fe7-f4b5-4273-96c0-592e487b8650}</layerKey><action><type>FWP_ACTION_BLOCK</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_LOCAL_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>445</uint16></conditionValue></item></filterCondition><filterId>104</filterId></item>
<item><displayData><name>Mystery deny</name></displayData><providerKey>{P-GONE}</providerKey><layerKey>{a3b42c97-9f04-4672-b87e-cee9c483257f}</layerKey><action><type>FWP_ACTION_BLOCK</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_LOCAL_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>445</uint16></conditionValue></item></filterCondition><filterId>105</filterId></item>
<item><displayData><name>AVG other port</name></displayData><providerKey>{P-AVG}</providerKey><layerKey>{e1cd9fe7-f4b5-4273-96c0-592e487b8650}</layerKey><action><type>FWP_ACTION_BLOCK</type></action><filterCondition><item><fieldKey>FWPM_CONDITION_IP_LOCAL_PORT</fieldKey><conditionValue><type>FWP_UINT16</type><uint16>80</uint16></conditionValue></item></filterCondition><filterId>106</filterId></item>
</filters></wfpdiag>
'@
$stateRaw = @'
<providers>
<item><providerKey>{P-AVG}</providerKey>
 <displayData>
  <name>AVG</name>
 </displayData></item>
<item><providerKey>{P-CODEX}</providerKey><displayData><name>Codex Windows Sandbox WFP</name></displayData></item>
<item><providerKey>{P-MS}</providerKey><displayData><name>Microsoft Corporation</name></displayData></item>
</providers>
<layers>
<item><layerKey>{e1cd9fe7-f4b5-4273-96c0-592e487b8650}</layerKey><displayData><name>ALE Receive/Accept v4 Layer</name></displayData></item>
</layers>
'@
$hits = @(Find-InboundSmbDenyFilters -FiltersXml $filtersXml -StateRaw $stateRaw)
Assert-Equal 'wfp: exactly one third-party inbound deny on 445' 1 $hits.Count
Assert-Equal 'wfp: provider resolved' 'AVG' $hits[0].Provider
Assert-Equal 'wfp: filter id'         '101' $hits[0].Id

# ---------------------------------------------------------------- network change notes
$prev = [pscustomobject]@{ Nets = @([pscustomobject]@{ Alias = 'Ethernet'; IPv4 = '192.168.1.14'; Profile = 'MSG_TE-Data' }) }
$curr = @([pscustomobject]@{ Alias = 'Wi-Fi'; IPv4 = '192.168.1.5'; Profile = 'MSG_TE-Data 2' })
$notes = @(Compare-Network $prev $curr)
Assert-True 'network: ip change detected'      (@($notes | Where-Object Kind -eq 'IpChanged').Count -eq 1)
Assert-True 'network: renamed profile detected' (@($notes | Where-Object Kind -eq 'ProfileRenamed').Count -eq 1)
Assert-Equal 'network: no previous snapshot -> no notes' 0 (@(Compare-Network $null $curr)).Count

# ---------------------------------------------------------------- share risks
$exposed = [pscustomobject]@{
    Name = 'Users'; Path = 'C:\Users'; Exists = $true
    ShareAces = @([pscustomobject]@{ Name = 'Everyone'; Sid = 'S-1-1-0'; Type = 'Allow'; Right = 'Full' })
    NtfsAces = @([pscustomobject]@{ Name = 'Everyone'; Sid = 'S-1-1-0'; Type = 'Allow'; Mask = [int64]1245631; InheritOnly = $false })
}
$risks = @(Get-ShareRisks $exposed $true)
Assert-True 'risks: whole profile folder'  (@($risks | Where-Object { $_ -like '*every user profile*' }).Count -eq 1)
Assert-True 'risks: everyone at share level' (@($risks | Where-Object { $_ -like "*'Everyone' has Full*" }).Count -eq 1)
Assert-True 'risks: guest warning'         (@($risks | Where-Object { $_ -like '*Guest*' }).Count -eq 1)
$tight = [pscustomobject]@{ Name = 'Docs'; Path = 'D:\Docs'; Exists = $true
    ShareAces = @([pscustomobject]@{ Name = 'Mike'; Sid = $user; Type = 'Allow'; Right = 'Change' })
    NtfsAces = @([pscustomobject]@{ Name = 'Mike'; Sid = $user; Type = 'Allow'; Mask = [int64]1245631; InheritOnly = $false }) }
Assert-Equal 'risks: tight share has none' 0 (@(Get-ShareRisks $tight $true)).Count

# ---------------------------------------------------------------- end-to-end scenarios (mock facts -> root cause)
function New-MockCtx {
    param([hashtable]$Override = @{})
    $c = [ordered]@{
        Time = Get-Date; IsAdmin = $true; ClientIp = ''
        Networks = @([pscustomobject]@{ Alias = 'Wi-Fi'; Index = 12; IPv4 = '192.168.1.5'; Prefix = 24; Gateway = '192.168.1.1'; HasGateway = $true; Category = 'Private'; Profile = 'Home'; Virtual = $false })
        ServerRunning = $true; Listening445 = $true
        Shares = @($tight)
        SmbConfig = [pscustomobject]@{ EnableSMB2Protocol = $true; EnableSMB1Protocol = $false; RequireSecuritySignature = $false; EncryptData = $false }
        FwRules = @([pscustomobject]@{ Name = 'FPS-SMB-In-TCP'; Enabled = $true; Profile = 'Private, Domain'; Action = 'Allow' })
        FwProducts = @(); WfpDeny = @(); AuditEnabled = $true; Blocked = @(); Logons = @()
        Accounts = @([pscustomobject]@{ Name = 'Guest'; Enabled = $false; PasswordRequired = $false; Sid = 'S-1-5-21-1-2-3-501' },
                     [pscustomobject]@{ Name = 'mike'; Enabled = $true; PasswordRequired = $true; Sid = $user })
        Policy = [pscustomobject]@{ ForceGuest = 0; LimitBlankPasswordUse = 1; RestrictReceivingNTLMTraffic = $null }
        NetChanges = @(); Errors = @()
    }
    foreach ($k in $Override.Keys) { $c[$k] = $Override[$k] }
    [pscustomobject]$c
}
function Get-Diagnosis { param($Ctx) $f = @(Get-Findings $Ctx); [pscustomobject]@{ Findings = $f; Root = (Get-RootCause $f) } }

$d = Get-Diagnosis (New-MockCtx)
Assert-Equal 'healthy PC -> OK' 'OK' $d.Root.Level

$avgDeny = @([pscustomobject]@{ Id = '101'; Provider = 'AVG'; Name = '"Windows Networking In Public" rule, result=Deny'; Action = 'CALLOUT_TERMINATING'; Layer = 'ALE Receive/Accept v4 Layer' })
$blk = @(1..3 | ForEach-Object { [pscustomobject]@{ Time = (Get-Date); Source = '192.168.1.6'; Port = '445'; Filter = '1' } })
$pub = @([pscustomobject]@{ Alias = 'Wi-Fi'; Index = 12; IPv4 = '192.168.1.5'; Prefix = 24; Gateway = '192.168.1.1'; HasGateway = $true; Category = 'Public'; Profile = 'MSG_TE-Data 2'; Virtual = $false })
$pubRules = @([pscustomobject]@{ Name = 'FPS-SMB-In-TCP'; Enabled = $true; Profile = 'Public'; Action = 'Allow' })
$d = Get-Diagnosis (New-MockCtx @{ Networks = $pub; FwRules = $pubRules; WfpDeny = $avgDeny; Blocked = $blk; FwProducts = @('AVG Antivirus') })
Assert-Equal 'AVG scenario -> FAIL'                  'FAIL' $d.Root.Level
Assert-Equal 'AVG scenario -> root cause is the security software' 'thirdparty' $d.Root.Finding.Id
Assert-True  'AVG scenario -> advice names the AVG setting' ($d.Root.Finding.FixText -like '*Enhanced Firewall*')
Assert-True  'AVG scenario -> blocked phone IP listed' (@($d.Findings | Where-Object { $_.Id -eq 'blocked' -and $_.Detail -like '*192.168.1.6*' }).Count -eq 1)
Assert-True  'AVG scenario -> offers set-to-Private'  (@($d.Findings | Where-Object { $_.FixId -eq 'net-private' }).Count -eq 1)

$d = Get-Diagnosis (New-MockCtx @{ ServerRunning = $false; Listening445 = $false })
Assert-Equal 'server stopped -> root cause'  'server' $d.Root.Finding.Id
Assert-Equal 'server stopped -> auto fix'    'start-server' $d.Root.Finding.FixId

$d = Get-Diagnosis (New-MockCtx @{ Networks = $pub; FwRules = @([pscustomobject]@{ Name = 'x'; Enabled = $true; Profile = 'Domain'; Action = 'Allow' }) })
Assert-Equal 'no firewall rule for profile -> root cause' 'fw-Wi-Fi' $d.Root.Finding.Id
Assert-Equal 'no firewall rule for profile -> fix arg'    'Public'   $d.Root.Finding.FixArg

$d = Get-Diagnosis (New-MockCtx @{ ClientIp = '10.0.0.7'; Logons = @(); Blocked = @() })
Assert-Equal 'device on other subnet -> root cause' 'client-subnet' $d.Root.Finding.Id

$d = Get-Diagnosis (New-MockCtx @{ ClientIp = '192.168.1.6' })
Assert-True 'silent device -> says nothing arrived' (@($d.Findings | Where-Object { $_.Id -eq 'client-silent' }).Count -eq 1)
Assert-Equal 'silent device alone is not a hard failure' 'OK' $d.Root.Level

$bad = @([pscustomobject]@{ Time = (Get-Date); Result = 'FAILED'; User = 'PC\mike'; From = '192.168.1.6'; Device = 'ANDROID'; Auth = 'NTLM'; Reason = 'wrong password' })
$d = Get-Diagnosis (New-MockCtx @{ Logons = $bad })
Assert-Equal 'refused login -> root cause' 'logon-fail' $d.Root.Finding.Id
Assert-True  'refused login -> advice about the password' ($d.Root.Finding.FixText -like '*password*')

$d = Get-Diagnosis (New-MockCtx @{ NetChanges = @([pscustomobject]@{ Kind = 'IpChanged'; Text = 'This PC address changed from 192.168.1.14 to 192.168.1.5.' }) })
Assert-True 'address change -> warned' (@($d.Findings | Where-Object { $_.Id -eq 'ip-changed' }).Count -eq 1)

$d = Get-Diagnosis (New-MockCtx @{ IsAdmin = $false })
Assert-True 'not admin -> warned' (@($d.Findings | Where-Object { $_.Id -eq 'admin' }).Count -eq 1)

$d = Get-Diagnosis (New-MockCtx @{ Policy = [pscustomobject]@{ ForceGuest = 0; LimitBlankPasswordUse = 1; RestrictReceivingNTLMTraffic = 2 } })
Assert-Equal 'NTLM blocked -> root cause' 'ntlm' $d.Root.Finding.Id

$d = Get-Diagnosis (New-MockCtx @{ Errors = @('shares: access denied'); Shares = @() })
Assert-True 'collector failure is not mistaken for "no shares"' (@($d.Findings | Where-Object { $_.Id -eq 'noshares' }).Count -eq 0)

# ---------------------------------------------------------------- fix plans
foreach ($id in 'start-server', 'enable-fw-audit', 'disable-guest') { Assert-True "fix plan exists: $id" ((Get-FixPlan $id $null).Run -is [scriptblock]) }
Assert-True 'fix plan: net-private needs confirmation text' ((Get-FixPlan 'net-private' @{ Index = 12; Alias = 'Wi-Fi' }).Warning -like '*trust*')
Assert-True 'fix plan: unknown id -> null' ($null -eq (Get-FixPlan 'nope' $null))

# ---------------------------------------------------------------- report
$d = Get-Diagnosis (New-MockCtx @{ Networks = $pub; FwRules = $pubRules; WfpDeny = $avgDeny; Blocked = $blk })
$report = Format-Report $d.Findings $d.Root '192.168.1.6'
Assert-True 'report mentions device and root cause' (($report -like '*192.168.1.6*') -and ($report -like '*Most likely cause*'))

Write-Host ""
if ($script:fail -eq 0) { Write-Host "All $($script:pass) checks passed." -ForegroundColor Green } else { Write-Host "$($script:fail) failed, $($script:pass) passed." -ForegroundColor Red; exit 1 }
