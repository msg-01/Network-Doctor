#requires -Version 5.1
<#
.SYNOPSIS
  SMB Doctor - finds out why a Windows shared folder can't be reached (from a phone,
  another PC...), applies the safe fixes, and shows who is connected and what they can reach.

.DESCRIPTION
  Start it with Start-SMB-Doctor.bat (it asks for Administrator rights).

  Structure of this file - dependencies only point DOWN the list:
    1. CORE        pure logic, no Windows calls            (unit-tested: SMB-Doctor.Tests.ps1)
    2. COLLECTORS  thin wrappers around Windows cmdlets    (the "humble" I/O layer)
    3. CHECKS      collected facts -> findings -> root cause
    4. FIXES       named actions, always confirmed and logged
    5. UI          WinForms window

  What it changes: nothing, unless you press a Fix button and confirm. Every applied fix
  is written to %ProgramData%\SMBDoctor\actions.log.
#>
param([switch]$NoElevate)

$ErrorActionPreference = 'Continue'
$script:LibraryMode = ($MyInvocation.InvocationName -eq '.')   # true when dot-sourced by the tests

# =====================================================================================
# 1. CORE (pure logic)
# =====================================================================================

$script:LevelName = @('None', 'Read', 'Change', 'Full')

function New-Finding {
    param([string]$Id, [string]$Severity, [string]$Title, [string]$Detail,
          [int]$Priority = 50, [string]$FixId = '', $FixArg = $null, [string]$FixText = '')
    [pscustomobject]@{
        Id = $Id; Severity = $Severity; Title = $Title; Detail = $Detail
        Priority = $Priority; FixId = $FixId; FixArg = $FixArg; FixText = $FixText
    }
}

function Get-RootCause {
    param($Findings)
    $all = @($Findings | Where-Object { $_ })
    $top = $all | Where-Object { $_.Severity -eq 'FAIL' } | Sort-Object Priority | Select-Object -First 1
    if ($top) { return [pscustomobject]@{ Level = 'FAIL'; Finding = $top; Text = "Most likely cause: $($top.Title)" } }
    $warn = $all | Where-Object { $_.Severity -eq 'WARN' } | Sort-Object Priority | Select-Object -First 1
    if ($warn) { return [pscustomobject]@{ Level = 'WARN'; Finding = $warn; Text = "No hard failure found on this PC. Most suspicious: $($warn.Title)" } }
    [pscustomobject]@{ Level = 'OK'; Finding = $null; Text = 'Nothing wrong found on this PC. If a device still cannot connect, check the device itself: saved address, Wi-Fi network, username and password.' }
}

$script:LogonFailureCodes = @{
    '0xc000006d' = 'username or password rejected'
    '0xc000006a' = 'wrong password'
    '0xc0000064' = 'username does not exist'
    '0xc0000072' = 'account disabled'
    '0xc000006e' = 'account restriction (for example a blank password is not allowed over the network)'
    '0xc000015b' = 'user is not allowed to log in over the network'
    '0xc0000070' = 'workstation restriction'
    '0xc0000234' = 'account locked out'
    '0xc000006f' = 'outside allowed logon hours'
    '0xc0000071' = 'password expired'
    '0xc0000193' = 'account expired'
    '0xc0000224' = 'user must change password at next logon'
}

function Get-LogonFailureText {
    param([string]$Status, [string]$SubStatus)
    $s = "$SubStatus".ToLower(); $t = "$Status".ToLower()
    if ($script:LogonFailureCodes.ContainsKey($s)) { return $script:LogonFailureCodes[$s] }
    if ($script:LogonFailureCodes.ContainsKey($t)) { return $script:LogonFailureCodes[$t] }
    if ($t) { return "failure code $t" }
    'unknown reason'
}

function Get-LogonFailureAdvice {
    param([string]$Reason)
    switch -Regex ($Reason) {
        'rejected|wrong password' { return "The device reached the PC but the username or password was refused. Re-enter them in the app. For a Microsoft account use the account's email address and its online password (not the Windows PIN), or create a separate local Windows user just for file sharing." }
        'does not exist' { return "The username typed in the app is not a Windows account on this PC. Use the exact account name (see 'whoami' or Settings > Accounts)." }
        'blank password|restriction' { return "Windows refuses network logins for an account with an empty password. Give the account a password and use it in the app." }
        'disabled' { return "The account used by the device is disabled. Enable it, or use a different account." }
        'locked' { return "The account is locked out after too many wrong passwords. Wait for the lockout to expire or unlock it, then retry with the right password." }
        'not allowed' { return "Windows policy 'Access this computer from the network' does not include this user. Add the user (or the Users group) in Local Security Policy > User Rights Assignment." }
        default { return "Check the username and password saved in the app." }
    }
}

function Get-ThirdPartyFirewallAdvice {
    param([string[]]$Providers, [string]$NetworkName)
    $p = (@($Providers) -join ', ')
    $net = if ($NetworkName) { "'$NetworkName'" } else { 'your current network' }
    if ($p -match 'AVG|Avast') {
        return "Open $p and mark $net as a trusted / Private network:`r`n  - Newer versions: Menu > Settings > Protection (or Web & Email) > Enhanced Firewall > Networks > choose 'I trust this network'.`r`n  - Older versions: Menu > Settings > Components > Firewall > Customize > Network profiles > change Public to Private.`r`nMenu names differ between versions - look for the firewall's network / profile setting. Then try the device again."
    }
    "Open the firewall settings of $p, find the network profile / network type of $net and set it to Private / Trusted / Home (or add an allow rule for file sharing: TCP port 445, from your local network). Then try the device again."
}

function ConvertTo-IpInt {
    param([string]$Ip)
    $b = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [Array]::Reverse($b)
    [uint64][BitConverter]::ToUInt32($b, 0)
}

function Test-InSubnet {
    param([string]$Ip, [string]$Network, [int]$Prefix)
    $mask = [uint64]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $Prefix))
    ((ConvertTo-IpInt $Ip) -band $mask) -eq ((ConvertTo-IpInt $Network) -band $mask)
}

function Test-RandomizedMac {
    param([string]$Mac)
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '')
    if ($hex.Length -lt 2) { return $false }
    $b = [Convert]::ToInt32($hex.Substring(0, 2), 16)
    ($b -band 2) -ne 0     # "locally administered" bit: phones use this for private Wi-Fi addresses
}

function ConvertTo-RuleProfileName {
    param([string]$Category)
    if ($Category -match 'Domain') { return 'Domain' }
    $Category
}

function Test-RuleCoversProfile {
    param($Rule, [string]$Category)
    if (-not $Rule.Enabled) { return $false }
    if ("$($Rule.Action)" -ne 'Allow') { return $false }
    $cat = ConvertTo-RuleProfileName $Category
    ("$($Rule.Profile)" -match 'Any|All') -or ("$($Rule.Profile)" -match [regex]::Escape($cat))
}

# ---- access evaluation ------------------------------------------------------------

function ConvertTo-RightsMask {
    param($Rights)
    $i = [int]$Rights
    [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes($i), 0)
}

function Get-LevelFromMask {
    param([int64]$Mask)
    $genericAll = 268435456; $genericWrite = 1073741824; $genericRead = 2147483648
    $full = 2032127   # FILE_ALL_ACCESS (0x1F01FF)
    if ((($Mask -band $full) -eq $full) -or ($Mask -band $genericAll)) { return 3 }
    if (($Mask -band 70) -or ($Mask -band $genericWrite)) { return 2 }   # create file/folder (2,4) or delete children (64)
    if (($Mask -band 1) -or ($Mask -band $genericRead)) { return 1 }
    0
}

function Get-NtfsLevel {
    param([string[]]$TokenSids, $Aces)
    $allow = [int64]0; $deny = [int64]0
    foreach ($a in @($Aces | Where-Object { $_ })) {
        if ($a.InheritOnly) { continue }
        if ($TokenSids -notcontains $a.Sid) { continue }
        if ($a.Type -eq 'Deny') { $deny = $deny -bor [int64]$a.Mask } else { $allow = $allow -bor [int64]$a.Mask }
    }
    Get-LevelFromMask ($allow -band (-bnot $deny))
}

function Get-ShareLevel {
    param([string[]]$TokenSids, $Aces)
    $max = 0
    foreach ($a in @($Aces | Where-Object { $_ })) {
        if ($TokenSids -notcontains $a.Sid) { continue }
        if ($a.Type -eq 'Deny') { return 0 }
        $lvl = switch ("$($a.Right)") { 'Full' { 3 } 'Change' { 2 } 'Read' { 1 } default { 0 } }
        if ($lvl -gt $max) { $max = $lvl }
    }
    $max
}

function Expand-TokenSids {
    # GroupMembers: group SID -> array of member SIDs. Adds every group the user is (nested) in.
    param([string[]]$Seed, [hashtable]$GroupMembers)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $Seed) { [void]$set.Add($s) }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($g in @($GroupMembers.Keys)) {
            if ($set.Contains($g)) { continue }
            foreach ($m in @($GroupMembers[$g])) {
                if ($set.Contains($m)) { if ($set.Add($g)) { $changed = $true }; break }
            }
        }
    }
    @($set)
}

function Get-ShareRisks {
    param($Share, [bool]$GuestEnabled)
    $r = New-Object System.Collections.Generic.List[string]
    if ($Share.Path -match '^[A-Za-z]:\\?$') { $r.Add('shares an entire drive') }
    elseif ($Share.Path -match '(?i)^[A-Za-z]:\\users\\?$') { $r.Add('shares every user profile on the PC') }
    $everyoneShare = @($Share.ShareAces | Where-Object { $_ -and $_.Sid -eq 'S-1-1-0' -and $_.Type -eq 'Allow' -and ($_.Right -in 'Full', 'Change') })
    if ($everyoneShare.Count -gt 0) { $r.Add("'Everyone' has $($everyoneShare[0].Right) access at share level") }
    $everyoneNtfs = Get-NtfsLevel @('S-1-1-0') $Share.NtfsAces
    if ($everyoneNtfs -ge 2) { $r.Add("'Everyone' can change files in the folder itself (NTFS permissions)") }
    if ($GuestEnabled -and $everyoneShare.Count -gt 0 -and $everyoneNtfs -ge 1) { $r.Add('with the Guest account enabled, a device can get in without any password') }
    @($r)
}

function Format-NtfsSummary {
    param($Aces)
    $lines = foreach ($a in @($Aces | Where-Object { $_ })) {
        if ($a.InheritOnly) { continue }
        "$($a.Name): $($a.Type) $($script:LevelName[(Get-LevelFromMask $a.Mask)])"
    }
    @($lines) -join '; '
}

function Format-ShareAclSummary {
    param($Aces)
    (@($Aces | Where-Object { $_ } | ForEach-Object { "$($_.Name): $($_.Type) $($_.Right)" })) -join '; '
}

# ---- Windows Filtering Platform: who blocks inbound SMB ----------------------------

# FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 / _V6 (the "incoming connection" decision points)
$script:InboundLayerGuids = @('e1cd9fe7-f4b5-4273-96c0-592e487b8650', 'a3b42c97-9f04-4672-b87e-cee9c483257f')

function Get-XmlText {
    param($Node, [string]$Path)
    $e = $Node.SelectSingleNode($Path)
    if ($e) { $e.InnerText.Trim() } else { '' }
}

function Resolve-WfpName {
    param([string]$StateRaw, [string]$Tag, [string]$Guid)
    if (-not $Guid) { return '' }
    $rx = "<$Tag>\s*" + [regex]::Escape($Guid) + "\s*</$Tag>\s*<displayData>\s*<name>([^<]*)</name>"
    $m = [regex]::Match($StateRaw, $rx, 'IgnoreCase')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}

function Find-InboundSmbDenyFilters {
    # Returns filters that (a) act on TCP 445, (b) decide INCOMING connections, (c) deny them,
    # and (d) belong to a non-Microsoft provider, i.e. a third-party firewall / security suite.
    param([string]$FiltersXml, [string]$StateRaw)
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($FiltersXml)
    $out = @()
    foreach ($n in $doc.SelectNodes("//item[filterCondition/item/conditionValue/uint16='445']")) {
        $action = (Get-XmlText $n 'action/type') -replace 'FWP_ACTION_', ''
        $name = Get-XmlText $n 'displayData/name'
        $provider = Resolve-WfpName $StateRaw 'providerKey' (Get-XmlText $n 'providerKey')
        $layerRaw = Get-XmlText $n 'layerKey'
        $layerGuid = $layerRaw.Trim('{', '}').ToLower()
        $layerName = Resolve-WfpName $StateRaw 'layerKey' $layerRaw
        $inbound = ($script:InboundLayerGuids -contains $layerGuid) -or ($layerName -match 'Receive/Accept|RECV_ACCEPT')
        $denies = ($action -match 'BLOCK') -or ($name -match 'deny|block')
        $allowRule = ($name -match 'result=Allow')
        $builtin = ($provider -match 'Microsoft|Windows|MPSSVC')
        if ($inbound -and $denies -and -not $allowRule -and $provider -and -not $builtin) {
            $out += [pscustomobject]@{ Id = (Get-XmlText $n 'filterId'); Provider = $provider; Name = $name; Action = $action; Layer = $layerName }
        }
    }
    $out
}

function ConvertFrom-EventDataXml {
    param([string]$Xml)
    $d = @{}
    $x = [xml]$Xml
    foreach ($n in @($x.Event.EventData.Data)) { if ($n) { $d[$n.Name] = $n.'#text' } }
    $d
}

function Compare-Network {
    # Previous and current network snapshots -> notes about what changed (the usual "it worked yesterday" causes)
    param($Previous, $Current)
    $notes = @()
    if (-not $Previous) { return $notes }
    $prev = @($Previous.Nets | Where-Object { $_ })
    $curr = @($Current | Where-Object { $_ })
    if ($prev.Count -gt 0 -and $curr.Count -gt 0) {
        $prevIps = @($prev | ForEach-Object { $_.IPv4 })
        $currIps = @($curr | ForEach-Object { $_.IPv4 })
        if (@($currIps | Where-Object { $prevIps -contains $_ }).Count -eq 0) {
            $notes += [pscustomobject]@{ Kind = 'IpChanged'; Text = "This PC's address changed from $($prevIps -join ', ') to $($currIps -join ', ')." }
        }
    }
    foreach ($c in $curr) {
        if ($c.Profile -match '^(.*?) \d+$') {
            $base = $Matches[1]
            if (@($prev | Where-Object { $_.Profile -eq $base }).Count -gt 0) {
                $notes += [pscustomobject]@{ Kind = 'ProfileRenamed'; Text = "Windows now treats this network as a new one: '$($c.Profile)' (it was '$base'). New networks start as Public, which can reset firewall and antivirus trust." }
            }
        }
    }
    $notes
}

function Format-Report {
    param($Findings, $RootCause, [string]$ClientIp)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("SMB Doctor report - $(Get-Date -Format 'yyyy-MM-dd HH:mm') - $env:COMPUTERNAME")
    if ($ClientIp) { [void]$sb.AppendLine("Device checked: $ClientIp") }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine($RootCause.Text)
    [void]$sb.AppendLine('')
    foreach ($f in @($Findings)) {
        [void]$sb.AppendLine("[$($f.Severity)] $($f.Title)")
        if ($f.Detail) { [void]$sb.AppendLine(('    ' + ($f.Detail -replace "(\r?\n)", '$1    '))) }
        if ($f.FixText) { [void]$sb.AppendLine(('    What to do: ' + ($f.FixText -replace "(\r?\n)", '$1    '))) }
        [void]$sb.AppendLine('')
    }
    $sb.ToString()
}

# =====================================================================================
# 2. COLLECTORS (I/O - thin wrappers around Windows)
# =====================================================================================

function Get-DataDir {
    $base = $env:ProgramData
    if (-not $base) { $base = [IO.Path]::GetTempPath() }
    $d = Join-Path $base 'SMBDoctor'
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $d
}

function Write-ActionLog {
    param([string]$Text)
    try { Add-Content -Path (Join-Path (Get-DataDir) 'actions.log') -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Text) } catch {}
}

function Write-CrashLog {
    param($ErrorRecord)
    try { Add-Content -Path (Join-Path (Get-DataDir) 'crash.log') -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}`r`n{2}" -f (Get-Date), $ErrorRecord, $ErrorRecord.ScriptStackTrace) } catch {}
}

function Get-NetworkInfo {
    foreach ($c in @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address })) {
        $ip = @($c.IPv4Address)[0]
        [pscustomobject]@{
            Alias      = $c.InterfaceAlias
            Index      = $c.InterfaceIndex
            IPv4       = "$($ip.IPAddress)"
            Prefix     = [int]$ip.PrefixLength
            Gateway    = (@($c.IPv4DefaultGateway.NextHop) -join ',')
            HasGateway = [bool]$c.IPv4DefaultGateway
            Category   = "$($c.NetProfile.NetworkCategory)"
            Profile    = "$($c.NetProfile.Name)"
            Virtual    = [bool]($c.InterfaceDescription -match 'VMware|VirtualBox|Hyper-V|vEthernet|TAP-|WSL|Loopback')
        }
    }
}

function ConvertTo-SidString {
    param([string]$Name)
    try { (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
}

function Get-ShareInfo {
    foreach ($s in @(Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special })) {
        $shareAces = @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ Name = "$($_.AccountName)"; Sid = (ConvertTo-SidString "$($_.AccountName)"); Type = "$($_.AccessControlType)"; Right = "$($_.AccessRight)" }
        })
        $ntfs = @()
        $exists = [bool](Test-Path -LiteralPath $s.Path)
        if ($exists) {
            try {
                foreach ($a in (Get-Acl -LiteralPath $s.Path).Access) {
                    $sid = try { $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
                    $ntfs += [pscustomobject]@{
                        Name = "$($a.IdentityReference)"; Sid = $sid; Type = "$($a.AccessControlType)"
                        Mask = (ConvertTo-RightsMask $a.FileSystemRights)
                        InheritOnly = ("$($a.PropagationFlags)" -match 'InheritOnly')
                    }
                }
            } catch {}
        }
        [pscustomobject]@{ Name = $s.Name; Path = $s.Path; Exists = $exists; ShareAces = $shareAces; NtfsAces = $ntfs }
    }
}

function Get-AdminShareNames {
    @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Special -and $_.Name -match '^[A-Za-z]\$$' } | ForEach-Object { $_.Name })
}

function Get-LocalGroupMap {
    $map = @{}
    foreach ($g in @(Get-LocalGroup -ErrorAction SilentlyContinue)) {
        $members = @()
        try {
            $members = @(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop | ForEach-Object { $_.SID.Value })
        } catch {
            # Get-LocalGroupMember fails on orphaned accounts; ADSI still works
            try {
                $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$($g.Name),group"
                $members = @($grp.Invoke('Members') | ForEach-Object {
                    $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
                    (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
                })
            } catch {}
        }
        $map[$g.SID.Value] = $members
    }
    $map
}

function Get-UserTokenSids {
    param([string]$UserName, [hashtable]$GroupMap)
    $sid = ConvertTo-SidString $UserName
    if (-not $sid) { $sid = ConvertTo-SidString (($UserName -split '\\')[-1]) }
    if (-not $sid) { return $null }
    $isGuest = ($sid -like '*-501')
    $seed = @($sid, 'S-1-1-0', 'S-1-5-2')          # the user, Everyone, NETWORK
    if (-not $isGuest) { $seed += 'S-1-5-11' }      # Authenticated Users
    Expand-TokenSids -Seed $seed -GroupMembers $GroupMap
}

function Get-SmbFirewallRules {
    $rules = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'FPS-SMB-In*' })
    if ($rules.Count -eq 0) { $rules = @(Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*SMB-In*' }) }
    if ($rules.Count -eq 0) { $rules = @(Get-NetFirewallRule -Name 'FPS-SMB-In-TCP*' -ErrorAction SilentlyContinue) }
    foreach ($r in $rules) {
        [pscustomobject]@{ Name = $r.Name; Enabled = ("$($r.Enabled)" -eq 'True'); Profile = "$($r.Profile)"; Action = "$($r.Action)" }
    }
}

function Get-FirewallProducts {
    @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | ForEach-Object { "$($_.displayName)" })
}

function Get-WfpInboundSmbDenyFilters {
    $f = Join-Path $env:TEMP 'smbdoctor_filters.xml'
    $s = Join-Path $env:TEMP 'smbdoctor_state.xml'
    try {
        netsh wfp show filters file=$f | Out-Null
        netsh wfp show state file=$s | Out-Null
        Find-InboundSmbDenyFilters -FiltersXml (Get-Content -LiteralPath $f -Raw) -StateRaw (Get-Content -LiteralPath $s -Raw)
    } finally { Remove-Item $f, $s -ErrorAction SilentlyContinue }
}

$script:FwAuditGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'   # Audit "Filtering Platform Connection"

function Get-FirewallAuditEnabled {
    try {
        $arg = "/subcategory:$($script:FwAuditGuid)"
        $lines = @(auditpol /get $arg /r 2>$null | Where-Object { $_ -and $_.Trim() })
        if ($lines.Count -lt 2) { return $null }
        $v = ($lines[-1] -split ',')[-1].Trim()
        return ((([int]$v) -band 2) -ne 0)      # 2 = failure auditing on (blocked connections are failures)
    } catch { $null }
}

function Get-BlockedSmbEvents {
    param([int]$Hours = 24)
    $ms = [int64]$Hours * 3600000
    $xp = "*[System[(EventID=5157 or EventID=5152) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='DestPort']='445']]"
    foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 3000 -ErrorAction SilentlyContinue)) {
        $d = ConvertFrom-EventDataXml $e.ToXml()
        if ($d.Direction -ne '%%14592') { continue }   # inbound only
        [pscustomobject]@{ Time = $e.TimeCreated; Source = "$($d.SourceAddress)"; Port = "$($d.DestPort)"; Filter = "$($d.FilterRTID)" }
    }
}

function Get-LogonEvents {
    param([int]$Days = 1, [int]$Max = 600)
    $ms = [int64]$Days * 86400000
    $xp = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='LogonType']='3']]"
    foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $Max -ErrorAction SilentlyContinue)) {
        $d = ConvertFrom-EventDataXml $e.ToXml()
        $ok = ($e.Id -eq 4624)
        $user = "$($d.TargetUserName)"; $ip = "$($d.IpAddress)"
        if ($ok -and (($user -like '*$') -or ($user -eq 'ANONYMOUS LOGON') -or (-not $ip) -or ($ip -in '-', '::1', '127.0.0.1'))) { continue }
        $reason = ''
        if (-not $ok) { $reason = Get-LogonFailureText $d.Status $d.SubStatus }
        elseif ($user -eq 'Guest') { $reason = 'Guest login - no password needed' }
        [pscustomobject]@{
            Time = $e.TimeCreated; Result = $(if ($ok) { 'Success' } else { 'FAILED' })
            User = "$($d.TargetDomainName)\$user"; From = $ip; Device = "$($d.WorkstationName)"
            Auth = "$($d.AuthenticationPackageName)"; Reason = $reason
        }
    }
}

function Get-SessionInfo {
    $neigh = @{}
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $neigh["$($n.IPAddress)"] = "$($n.LinkLayerAddress)" }
    foreach ($s in @(Get-SmbSession -ErrorAction SilentlyContinue)) {
        $ip = "$($s.ClientComputerName)"
        $mac = $neigh[$ip]
        [pscustomobject]@{
            SessionId = $s.SessionId; Client = $ip; User = "$($s.ClientUserName)"; MAC = $mac
            RandomMac = $(if ($mac) { Test-RandomizedMac $mac } else { $false })
            Dialect = "$($s.Dialect)"; Opens = $s.NumOpens; IdleSec = $s.SecondsIdle; ConnectedSec = $s.SecondsExists
        }
    }
}

function Get-OpenFileInfo {
    foreach ($f in @(Get-SmbOpenFile -ErrorAction SilentlyContinue)) {
        if ("$($f.Path)" -notmatch '^[A-Za-z]:\\') { continue }   # skip internal named pipes
        [pscustomobject]@{ FileId = $f.FileId; SessionId = $f.SessionId; Path = "$($f.Path)"; User = "$($f.ClientUserName)"; Client = "$($f.ClientComputerName)"; Locks = $f.Locks }
    }
}

function Get-AccountInfo {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        [pscustomobject]@{ Name = $u.Name; Enabled = [bool]$u.Enabled; PasswordRequired = [bool]$u.PasswordRequired; Sid = $u.SID.Value }
    }
}

function Get-SecurityPolicyInfo {
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    $msv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
    [pscustomobject]@{
        ForceGuest = $lsa.forceguest; LimitBlankPasswordUse = $lsa.LimitBlankPasswordUse
        RestrictReceivingNTLMTraffic = $msv.RestrictReceivingNTLMTraffic
    }
}

function Get-LastKnownNetwork {
    $p = Join-Path (Get-DataDir) 'last-network.json'
    if (Test-Path $p) { try { Get-Content $p -Raw | ConvertFrom-Json } catch { $null } }
}

function Save-LastKnownNetwork {
    param($Networks)
    $nets = @($Networks | Where-Object { $_ -and -not $_.Virtual -and $_.HasGateway } | ForEach-Object { @{ Alias = $_.Alias; IPv4 = $_.IPv4; Profile = $_.Profile } })
    if ($nets.Count -eq 0) { return }
    try { ConvertTo-Json @{ Time = (Get-Date).ToString('s'); Nets = $nets } -Depth 4 | Set-Content (Join-Path (Get-DataDir) 'last-network.json') } catch {}
}

function Get-DiagnosticContext {
    param([string]$ClientIp = '', [scriptblock]$OnProgress = $null)
    $errors = New-Object System.Collections.Generic.List[string]
    function Get-Safe { param([string]$Name, [scriptblock]$Body) try { & $Body } catch { $errors.Add("${Name}: $($_.Exception.Message)") } }
    function Say { param([string]$Text) if ($OnProgress) { & $OnProgress $Text } }

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    Say 'Reading network and shares...'
    $nets = @(Get-Safe 'network' { Get-NetworkInfo })
    $svc = Get-Safe 'service' { Get-Service LanmanServer -ErrorAction Stop }
    $shares = @(Get-Safe 'shares' { Get-ShareInfo })
    $listening = Get-Safe 'listening' { @(Get-NetTCPConnection -LocalPort 445 -State Listen -ErrorAction SilentlyContinue).Count -gt 0 }
    $smb = Get-Safe 'smbconfig' { Get-SmbServerConfiguration -ErrorAction Stop }

    Say 'Reading firewall and security software...'
    $rules = @(Get-Safe 'firewall rules' { Get-SmbFirewallRules })
    $products = @(Get-Safe 'firewall products' { Get-FirewallProducts })
    $deny = @(); $audit = $null; $blocked = @(); $logons = @()
    if ($isAdmin) {
        Say 'Looking for third-party firewall rules (takes a few seconds)...'
        $deny = @(Get-Safe 'wfp' { Get-WfpInboundSmbDenyFilters })
        $audit = Get-Safe 'audit' { Get-FirewallAuditEnabled }
        Say 'Reading the Security log...'
        $blocked = @(Get-Safe 'blocked events' { Get-BlockedSmbEvents -Hours 24 })
        $logons = @(Get-Safe 'logon events' { Get-LogonEvents -Days 1 })
    }

    Say 'Reading accounts and policy...'
    $accounts = @(Get-Safe 'accounts' { Get-AccountInfo })
    $policy = Get-Safe 'policy' { Get-SecurityPolicyInfo }

    $changes = @()
    $prev = Get-LastKnownNetwork
    $primary = @($nets | Where-Object { $_ -and -not $_.Virtual -and $_.HasGateway })
    $changes = @(Compare-Network $prev $primary)
    Save-LastKnownNetwork $nets

    [pscustomobject]@{
        Time = Get-Date; IsAdmin = $isAdmin; ClientIp = $ClientIp
        Networks = $nets
        ServerRunning = $(if ($svc) { "$($svc.Status)" -eq 'Running' } else { $null })
        Shares = $shares; Listening445 = $listening; SmbConfig = $smb
        FwRules = $rules; FwProducts = $products; WfpDeny = $deny; AuditEnabled = $audit
        Blocked = $blocked; Logons = $logons; Accounts = $accounts; Policy = $policy
        NetChanges = $changes; Errors = @($errors)
    }
}

# =====================================================================================
# 3. CHECKS (facts -> findings)
# =====================================================================================

function Test-CollectorFailed {
    param($Ctx, [string]$Name)
    @($Ctx.Errors | Where-Object { $_ -like "${Name}:*" }).Count -gt 0
}

function Get-Findings {
    param($Ctx)
    $f = New-Object System.Collections.Generic.List[object]
    $primary = @($Ctx.Networks | Where-Object { $_ -and -not $_.Virtual -and $_.HasGateway })
    $shares = @($Ctx.Shares | Where-Object { $_ })
    $rules = @($Ctx.FwRules | Where-Object { $_ })
    $deny = @($Ctx.WfpDeny | Where-Object { $_ })
    $blocked = @($Ctx.Blocked | Where-Object { $_ })
    $logons = @($Ctx.Logons | Where-Object { $_ })
    $accts = @($Ctx.Accounts | Where-Object { $_ })
    $guest = $accts | Where-Object { $_.Sid -like '*-501' } | Select-Object -First 1
    $guestEnabled = [bool]($guest -and $guest.Enabled)
    $nl = "`r`n"

    if (-not $Ctx.IsAdmin) {
        $f.Add((New-Finding 'admin' 'WARN' 'Not running as Administrator' 'Event logs, the connection list and fixes need Administrator rights, so this result is incomplete.' 5 -FixText 'Close the tool and start it again with Start-SMB-Doctor.bat, then approve the Windows prompt.'))
    }

    # --- file sharing service / protocol ---
    if ($Ctx.ServerRunning -eq $false) {
        $f.Add((New-Finding 'server' 'FAIL' 'The file-sharing service (Server) is not running' 'While this Windows service is stopped, nothing on this PC can answer file-sharing requests.' 10 'start-server' -FixText 'Start the Server service and set it to start automatically.'))
    } elseif ($Ctx.ServerRunning) {
        $f.Add((New-Finding 'server' 'OK' 'File-sharing service is running' '' 100))
    }
    if ($Ctx.SmbConfig -and $Ctx.SmbConfig.EnableSMB2Protocol -eq $false) {
        $f.Add((New-Finding 'smb2' 'FAIL' 'SMB 2/3 is turned off' 'Modern phones and PCs only speak SMB 2/3.' 11 -FixText 'Run in an Administrator PowerShell: Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force'))
    }

    # --- shares ---
    if (-not (Test-CollectorFailed $Ctx 'shares')) {
        if ($shares.Count -eq 0) {
            $f.Add((New-Finding 'noshares' 'FAIL' 'No shared folders exist on this PC' 'There is nothing for a device to open.' 12 -FixText 'Right-click the folder > Properties > Sharing > Advanced Sharing, or run New-SmbShare -Name <name> -Path <folder> -ChangeAccess <user>.'))
        }
        foreach ($s in $shares) {
            if (-not $s.Exists) {
                $f.Add((New-Finding "path-$($s.Name)" 'FAIL' "Shared folder '$($s.Name)' points to a path that does not exist" "Path: $($s.Path)$($nl)The drive may be missing or the folder was renamed or deleted." 13 -FixText 'Restore the folder (or plug the drive back in), or re-create the share on the new path.'))
            }
        }
        if ($shares.Count -gt 0 -and @($shares | Where-Object { $_.Exists }).Count -gt 0) {
            $f.Add((New-Finding 'shares-ok' 'OK' "Shared folders found: $((@($shares | ForEach-Object { $_.Name })) -join ', ')" '' 100))
        }
    }
    if ($Ctx.ServerRunning -and $Ctx.Listening445 -eq $false) {
        $f.Add((New-Finding 'listen' 'FAIL' 'Nothing is listening on TCP port 445' 'The service runs but is not accepting connections (often because a network adapter was just changed).' 14 -FixText 'Restart the Server service or reboot the PC.'))
    } elseif ($Ctx.Listening445) {
        $f.Add((New-Finding 'listen' 'OK' 'The PC is listening for file-sharing connections (port 445)' '' 100))
    }

    # --- network, address and Windows Firewall ---
    if ($primary.Count -eq 0 -and -not (Test-CollectorFailed $Ctx 'network')) {
        $f.Add((New-Finding 'net-none' 'WARN' 'This PC has no active network connection with a gateway' 'Without a normal LAN or Wi-Fi connection no device can reach it.' 21 -FixText 'Connect the PC to the same router as the device.'))
    }
    foreach ($n in $primary) {
        $cat = ConvertTo-RuleProfileName $n.Category
        $covered = @($rules | Where-Object { Test-RuleCoversProfile $_ $cat }).Count -gt 0
        if ($rules.Count -gt 0 -and -not $covered) {
            $f.Add((New-Finding "fw-$($n.Alias)" 'FAIL' "Windows Firewall blocks file sharing on '$($n.Alias)' ($cat network)" "None of the 'File and Printer Sharing (SMB-In)' rules is enabled for the $cat profile, so incoming connections are refused." 20 'enable-smb-rule' $cat 'Enable the SMB-In firewall rule for this network profile.'))
        } elseif ($rules.Count -gt 0) {
            $f.Add((New-Finding "fw-$($n.Alias)" 'OK' "Windows Firewall allows file sharing on '$($n.Alias)' ($cat network)" '' 100))
        }
        if ($n.Category -eq 'Public') {
            $extra = ''
            if (@($Ctx.FwProducts | Where-Object { $_ }).Count -gt 0) { $extra = "$($nl)Security software installed: $((@($Ctx.FwProducts)) -join ', '). Such programs often block file sharing on networks they consider Public." }
            $f.Add((New-Finding "public-$($n.Alias)" 'WARN' "Network '$($n.Profile)' is set to Public" "Windows treats a network it has not seen before as Public. Public is meant for cafes and airports and is stricter than a home network.$extra" 55 'net-private' @{ Index = $n.Index; Alias = $n.Alias } 'Switch it to Private (only if this is a network you trust).'))
        }
    }
    foreach ($c in @($Ctx.NetChanges | Where-Object { $_ })) {
        if ($c.Kind -eq 'IpChanged') {
            $f.Add((New-Finding 'ip-changed' 'WARN' 'This PC got a new address since the last check' "$($c.Text)$($nl)A device that saved the old address (for example in the My Files app) can no longer find the PC." 22 -FixText 'Change the saved address on the device to the new one. To stop it happening again, reserve this PC an address in the router (DHCP reservation) or set a static IP.'))
        } else {
            $f.Add((New-Finding 'net-renamed' 'INFO' 'Windows sees this network as a new one' $c.Text 60))
        }
    }

    # --- third-party firewall (the AVG-type problem) ---
    if ($deny.Count -gt 0) {
        $providers = @($deny | ForEach-Object { $_.Provider } | Sort-Object -Unique)
        $anyPublic = @($primary | Where-Object { $_.Category -eq 'Public' }).Count -gt 0
        $sev = if ($blocked.Count -gt 0 -or $anyPublic) { 'FAIL' } else { 'WARN' }
        $netName = ''
        if ($primary.Count -gt 0) { $netName = $primary[0].Profile }
        $names = @($deny | Select-Object -ExpandProperty Name -Unique | Select-Object -First 4) -join $nl
        $f.Add((New-Finding 'thirdparty' $sev "The security software ($($providers -join ', ')) is set to deny incoming file sharing" "It has rules that refuse connections to port 445, usually applied to networks it classes as Public / untrusted.$($nl)Rules found:$($nl)$names" 15 'manual-guide' -FixText (Get-ThirdPartyFirewallAdvice $providers $netName)))
    }

    # --- blocked connections and audit ---
    if ($blocked.Count -gt 0) {
        $lines = @($blocked | Group-Object Source | Sort-Object Count -Descending | ForEach-Object {
            $last = ($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Time
            "$($_.Name): blocked $($_.Count) time(s), latest $($last.ToString('yyyy-MM-dd HH:mm'))"
        })
        $f.Add((New-Finding 'blocked' 'FAIL' "Incoming file-sharing connections were blocked ($($blocked.Count) in the last 24h)" "Devices that tried and were turned away:$($nl)$($lines -join $nl)$($nl)The connection is stopped before any password is checked." 16 -FixText 'See the finding about the firewall / security software. Once fixed, this list should stop growing.'))
    } elseif ($Ctx.IsAdmin -and $Ctx.AuditEnabled -eq $false) {
        $f.Add((New-Finding 'audit-off' 'INFO' 'Blocked connections are not being recorded' 'Windows is not logging firewall blocks, so a blocked device would leave no trace.' 70 'enable-fw-audit' -FixText 'Turn on firewall failure auditing, try the device again, then run the diagnosis again.'))
    }

    # --- logins ---
    $fails = @($logons | Where-Object { $_.Result -eq 'FAILED' })
    if ($fails.Count -gt 0) {
        $g = @($fails | Group-Object { "$($_.From)|$($_.User)|$($_.Reason)" } | Sort-Object Count -Descending)
        $top = $g[0].Group[0]
        $latest = $logons | Sort-Object Time -Descending | Select-Object -First 1
        $sev = if ($latest.Result -eq 'FAILED') { 'FAIL' } else { 'WARN' }
        $lines = @($g | Select-Object -First 5 | ForEach-Object { "$($_.Count)x  $($_.Group[0].User) from $($_.Group[0].From): $($_.Group[0].Reason)" })
        $f.Add((New-Finding 'logon-fail' $sev "Devices reached the PC but the login was refused ($($fails.Count) in the last 24h)" ($lines -join $nl) 30 -FixText (Get-LogonFailureAdvice $top.Reason)))
    }

    # --- the device side ---
    if ($Ctx.ClientIp) {
        try {
            $same = $false
            foreach ($n in $primary) { if (Test-InSubnet $Ctx.ClientIp $n.IPv4 $n.Prefix) { $same = $true } }
            if ($primary.Count -gt 0 -and -not $same) {
                $f.Add((New-Finding 'client-subnet' 'FAIL' "The device ($($Ctx.ClientIp)) is on a different network than this PC" "This PC is on $((@($primary | ForEach-Object { "$($_.IPv4)/$($_.Prefix)" })) -join ', '). Devices on different networks cannot reach each other's shares." 25 -FixText 'Put the device on the same Wi-Fi/router as the PC: not mobile data, not a guest network, not a VPN, and not a second router.'))
            } elseif ($same) {
                $f.Add((New-Finding 'client-subnet' 'OK' "The device ($($Ctx.ClientIp)) is on the same network as this PC" '' 100))
            }
        } catch { }
        $fromClient = @($logons | Where-Object { $_.From -eq $Ctx.ClientIp }) + @($blocked | Where-Object { $_.Source -eq $Ctx.ClientIp })
        if ($fromClient.Count -eq 0 -and $Ctx.IsAdmin) {
            $why = 'Nothing from that address reached this PC in the last 24 hours (no blocked attempts, no logins).'
            if ($Ctx.AuditEnabled -eq $false) { $why += "$($nl)Firewall logging is off, so blocked attempts would not show - turn it on, retry the device, and run the diagnosis again." }
            $f.Add((New-Finding 'client-silent' 'INFO' "No traffic from $($Ctx.ClientIp) was seen" $why 40 -FixText 'Check on the device: the saved address of this PC, that it is on the same Wi-Fi network, and that it is actually trying to connect.'))
        }
    }

    # --- accounts and policy ---
    if ($guestEnabled) {
        $f.Add((New-Finding 'guest' 'WARN' 'The Guest account is enabled' 'With Guest on and a share open to Everyone, any device on the network can read (and maybe change) that folder without a password.' 50 'disable-guest' -FixText 'Set up a real username and password in the phone app first, then turn Guest off.'))
    }
    if ($Ctx.Policy) {
        if ($Ctx.Policy.ForceGuest -eq 1) {
            $f.Add((New-Finding 'forceguest' 'WARN' "Sharing is in 'Guest only' mode" 'Every network login is treated as Guest, so usernames and passwords are ignored.' 35 -FixText "Local Security Policy > Local Policies > Security Options > 'Network access: Sharing and security model for local accounts' > Classic."))
        }
        if ($Ctx.Policy.RestrictReceivingNTLMTraffic -eq 2) {
            $f.Add((New-Finding 'ntlm' 'FAIL' 'Incoming NTLM logins are blocked by policy' 'Phones and most non-domain devices log in with NTLM, so every attempt fails.' 28 -FixText "Local Security Policy > Security Options > 'Network security: Restrict NTLM: Incoming NTLM traffic' > Allow all."))
        }
        foreach ($a in @($accts | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and $_.Sid -notlike '*-501' })) {
            if ($Ctx.Policy.LimitBlankPasswordUse -ne 0) {
                $f.Add((New-Finding "blank-$($a.Name)" 'WARN' "Account '$($a.Name)' may have no password" 'Windows blocks network logins for accounts without a password.' 36 -FixText 'Give the account a password and use it in the app.'))
            }
        }
    }
    if ($Ctx.SmbConfig) {
        if ($Ctx.SmbConfig.RequireSecuritySignature -or $Ctx.SmbConfig.EncryptData) {
            $f.Add((New-Finding 'smb-strict' 'WARN' 'The PC requires SMB signing or encryption' 'Some phone apps cannot do this and fail to connect.' 45 -FixText 'Only relax this if the app cannot connect: Set-SmbServerConfiguration -RequireSecuritySignature $false -EncryptData $false -Force'))
        }
        if ($Ctx.SmbConfig.EnableSMB1Protocol) {
            $f.Add((New-Finding 'smb1' 'WARN' 'The old, insecure SMB1 protocol is enabled' 'Phones do not need it, and it has well-known security holes.' 56 -FixText 'Run: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force (unless an old device such as a scanner needs it).'))
        }
    }

    # --- exposure ---
    foreach ($s in $shares) {
        $risks = @(Get-ShareRisks $s $guestEnabled)
        if ($risks.Count -gt 0) {
            $f.Add((New-Finding "exposure-$($s.Name)" 'WARN' "Share '$($s.Name)' is open wider than it needs to be" "Folder: $($s.Path)$($nl)- $($risks -join "$($nl)- ")" 52 -FixText "Give access to a named user instead of Everyone: Revoke-SmbShareAccess -Name '$($s.Name)' -AccountName Everyone -Force; Grant-SmbShareAccess -Name '$($s.Name)' -AccountName <user> -AccessRight Change -Force"))
        }
    }

    foreach ($e in @($Ctx.Errors)) {
        $f.Add((New-Finding 'collector' 'INFO' 'A check could not run' $e 95))
    }
    if (-not @($f | Where-Object { $_.Severity -in 'FAIL', 'WARN' })) {
        $f.Add((New-Finding 'allok' 'OK' 'No problems found on this PC' 'File sharing is on, allowed through the firewall, and nothing is being blocked or refused.' 99))
    }
    @($f | Sort-Object @{ Expression = { -[int]$script:SevRankMap[$_.Severity] } }, Priority)
}
$script:SevRankMap = @{ FAIL = 3; WARN = 2; INFO = 1; OK = 0 }

# =====================================================================================
# 4. FIXES (always confirmed in the UI, always logged)
# =====================================================================================

function Enable-SmbFirewallRule {
    param([string]$Category)
    $rules = @(Get-SmbFirewallRules)
    $cat = ConvertTo-RuleProfileName $Category
    $cover = @($rules | Where-Object { ("$($_.Profile)" -match 'Any|All') -or ("$($_.Profile)" -match [regex]::Escape($cat)) })
    if ($cover.Count -gt 0) {
        foreach ($r in $cover) { Enable-NetFirewallRule -Name $r.Name -ErrorAction Stop }
        return "Enabled $($cover.Count) SMB-In firewall rule(s) for the $cat profile."
    }
    if ($rules.Count -gt 0) {
        $r = $rules[0]
        $profiles = ("$($r.Profile)" -replace '\s', '') + ",$cat"
        Set-NetFirewallRule -Name $r.Name -Profile $profiles -Enabled True -ErrorAction Stop
        return "Extended the SMB-In rule '$($r.Name)' to the $cat profile and enabled it."
    }
    throw 'No SMB-In firewall rule was found to enable.'
}

function Get-FixPlan {
    param([string]$FixId, $Arg)
    switch ($FixId) {
        'start-server' {
            return [pscustomobject]@{
                Title = 'Start the file-sharing (Server) service'
                Commands = @('Set-Service LanmanServer -StartupType Automatic', 'Start-Service LanmanServer')
                Warning = ''
                Run = { param($a) Set-Service LanmanServer -StartupType Automatic -ErrorAction Stop; Start-Service LanmanServer -ErrorAction Stop; 'The Server service is running.' }
            }
        }
        'enable-smb-rule' {
            return [pscustomobject]@{
                Title = "Allow file sharing through Windows Firewall on $Arg networks"
                Commands = @("Enable-NetFirewallRule -Name <the 'File and Printer Sharing (SMB-In)' rule for the $Arg profile>")
                Warning = "This opens TCP port 445 on $Arg networks. Prefer doing this only on a network you trust."
                Run = { param($a) Enable-SmbFirewallRule -Category ([string]$a) }
            }
        }
        'net-private' {
            return [pscustomobject]@{
                Title = "Set the network '$($Arg.Alias)' to Private"
                Commands = @("Set-NetConnectionProfile -InterfaceIndex $($Arg.Index) -NetworkCategory Private", "Make sure the SMB-In firewall rule is enabled for the Private profile")
                Warning = "Only do this on a network you trust (home or office), never on public Wi-Fi. If you use AVG/Avast or similar, you may also need to mark the network as trusted inside that program."
                Run = { param($a) Set-NetConnectionProfile -InterfaceIndex $a.Index -NetworkCategory Private -ErrorAction Stop; $m = Enable-SmbFirewallRule -Category 'Private'; "Network '$($a.Alias)' is now Private. $m" }
            }
        }
        'enable-fw-audit' {
            return [pscustomobject]@{
                Title = 'Record blocked connections in the Security log'
                Commands = @('auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable')
                Warning = 'Adds an entry to the Security event log each time the firewall blocks something. Undo later with the same command ending in /failure:disable.'
                Run = { param($a) $sub = "/subcategory:$($script:FwAuditGuid)"; $o = auditpol /set $sub /failure:enable 2>&1; if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $o" }; 'Firewall failure auditing is on. Now try the device again, then run the diagnosis again.' }
            }
        }
        'disable-guest' {
            return [pscustomobject]@{
                Title = 'Turn off the Guest account'
                Commands = @('Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } | Disable-LocalUser')
                Warning = 'If a device currently connects as Guest (no password), it will stop working. Set up a real username and password in that app first. Undo with Enable-LocalUser.'
                Run = { param($a) $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }; $g | Disable-LocalUser -ErrorAction Stop; 'The Guest account is disabled.' }
            }
        }
        default { return $null }
    }
}

function Invoke-Fix {
    param([string]$FixId, $Arg)
    $plan = Get-FixPlan $FixId $Arg
    if (-not $plan -or -not $plan.Run) { throw "There is no automatic fix for '$FixId'." }
    try {
        $out = @(& $plan.Run $Arg) -join "`r`n"
        Write-ActionLog "FIX OK   $FixId | $($plan.Title) | $out"
        $out
    } catch {
        Write-ActionLog "FIX FAIL $FixId | $($plan.Title) | $($_.Exception.Message)"
        throw
    }
}

# =====================================================================================
# 5. UI (WinForms)
# =====================================================================================

function Start-SmbDoctorUi {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName System.Data
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $script:Colors = @{
        FAIL = [System.Drawing.Color]::FromArgb(255, 205, 205); WARN = [System.Drawing.Color]::FromArgb(255, 241, 196)
        OK = [System.Drawing.Color]::FromArgb(214, 240, 214); INFO = [System.Drawing.Color]::FromArgb(222, 236, 250)
        Full = [System.Drawing.Color]::FromArgb(255, 205, 205); Change = [System.Drawing.Color]::FromArgb(255, 241, 196)
        Read = [System.Drawing.Color]::FromArgb(222, 236, 250); None = [System.Drawing.Color]::FromArgb(235, 235, 235)
    }
    $script:UI = @{}
    $script:Findings = @()
    $script:RootCause = $null
    $script:ShareCache = @()
    $script:AdminShares = @()
    $script:GroupMap = @{}
    $script:IpToDevice = @{}

    function Pt { param($x, $y) New-Object System.Drawing.Point($x, $y) }
    function Sz { param($w, $h) New-Object System.Drawing.Size($w, $h) }

    function New-Grid {
        $g = New-Object System.Windows.Forms.DataGridView
        $g.Dock = 'Fill'; $g.ReadOnly = $true; $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false
        $g.SelectionMode = 'FullRowSelect'; $g.MultiSelect = $false; $g.RowHeadersVisible = $false
        $g.AutoSizeColumnsMode = 'Fill'; $g.BackgroundColor = [System.Drawing.Color]::White
        $g.DefaultCellStyle.WrapMode = 'True'; $g.AutoSizeRowsMode = 'AllCells'
        $g.EnableHeadersVisualStyles = $true
        $g
    }

    function Set-GridData {
        param($Grid, $Rows, [string[]]$Columns, [scriptblock]$Colorize = $null, [string[]]$Hidden = @())
        $dt = New-Object System.Data.DataTable
        foreach ($c in $Columns) { [void]$dt.Columns.Add($c, [string]) }
        foreach ($r in @($Rows)) {
            if ($null -eq $r) { continue }
            $row = $dt.NewRow()
            foreach ($c in $Columns) { $row[$c] = "$($r.$c)" }
            [void]$dt.Rows.Add($row)
        }
        $Grid.DataSource = $dt
        foreach ($h in $Hidden) { if ($Grid.Columns[$h]) { $Grid.Columns[$h].Visible = $false } }
        if ($Colorize) {
            foreach ($row in $Grid.Rows) { $color = & $Colorize $row; if ($color) { $row.DefaultCellStyle.BackColor = $color } }
        }
    }

    function Get-SelectedRow { param($Grid) if ($Grid.SelectedRows.Count -gt 0) { $Grid.SelectedRows[0] } }

    function Show-TextDialog {
        param([string]$Title, [string]$Text)
        $d = New-Object System.Windows.Forms.Form
        $d.Text = $Title; $d.Size = Sz 760 520; $d.StartPosition = 'CenterParent'
        $t = New-Object System.Windows.Forms.TextBox
        $t.Multiline = $true; $t.ReadOnly = $true; $t.ScrollBars = 'Vertical'; $t.Dock = 'Fill'
        $t.Font = New-Object System.Drawing.Font('Consolas', 10); $t.Text = $Text
        $d.Controls.Add($t)
        $d.Add_Shown({ $t.SelectionStart = 0; $t.SelectionLength = 0 })
        [void]$d.ShowDialog($script:UI.Form)
    }

    function Invoke-Ui {
        param([scriptblock]$Action)
        $form = $script:UI.Form
        try { $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor; & $Action }
        catch {
            Write-CrashLog $_
            [void][System.Windows.Forms.MessageBox]::Show("Something went wrong:`r`n$($_.Exception.Message)", 'SMB Doctor', 'OK', 'Error')
        }
        finally { $form.Cursor = [System.Windows.Forms.Cursors]::Default }
    }

    function Set-Status { param([string]$Text) $script:UI.Status.Text = $Text; [System.Windows.Forms.Application]::DoEvents() }

    function New-Button { param($Text, $X, $Y, $W = 130) $b = New-Object System.Windows.Forms.Button; $b.Text = $Text; $b.Location = Pt $X $Y; $b.Size = Sz $W 26; $b }
    function New-TopBar { $p = New-Object System.Windows.Forms.Panel; $p.Dock = 'Top'; $p.Height = 42; $p }

    # ---------------- main window ----------------
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'SMB Doctor - shared folder diagnosis and connections'
    $form.Size = Sz 1200 780; $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:UI.Form = $form
    $tabs = New-Object System.Windows.Forms.TabControl; $tabs.Dock = 'Fill'
    $strip = New-Object System.Windows.Forms.StatusStrip
    $statusLbl = New-Object System.Windows.Forms.ToolStripStatusLabel; $statusLbl.Text = 'Ready'
    [void]$strip.Items.Add($statusLbl)
    $script:UI.Status = $statusLbl; $script:UI.Tabs = $tabs
    $form.Controls.Add($tabs); $form.Controls.Add($strip)

    # ---------------- tab 1: Diagnose ----------------
    $tabDiag = New-Object System.Windows.Forms.TabPage 'Diagnose'
    $gridF = New-Grid
    $detail = New-Object System.Windows.Forms.TextBox
    $detail.Multiline = $true; $detail.ReadOnly = $true; $detail.ScrollBars = 'Vertical'; $detail.Dock = 'Fill'
    $detail.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $pBottom = New-Object System.Windows.Forms.Panel; $pBottom.Dock = 'Bottom'; $pBottom.Height = 230
    $pFix = New-Object System.Windows.Forms.Panel; $pFix.Dock = 'Bottom'; $pFix.Height = 36
    $btnFix = New-Button 'Fix this...' 6 5 160; $btnFix.Enabled = $false
    [void]$pFix.Controls.Add($btnFix)
    [void]$pBottom.Controls.Add($detail); [void]$pBottom.Controls.Add($pFix)
    $banner = New-Object System.Windows.Forms.Label
    $banner.Dock = 'Top'; $banner.Height = 62; $banner.TextAlign = 'MiddleLeft'
    $banner.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $banner.Padding = New-Object System.Windows.Forms.Padding(10, 0, 10, 0)
    $banner.BackColor = [System.Drawing.Color]::FromArgb(240, 240, 240)
    $banner.Text = 'Press "Run diagnosis". Tip: enter your phone''s IP address first for a sharper answer.'
    $pTop = New-TopBar
    $lblIp = New-Object System.Windows.Forms.Label; $lblIp.Text = 'Device IP (optional, e.g. your phone):'; $lblIp.AutoSize = $true; $lblIp.Location = Pt 8 13
    $txtIp = New-Object System.Windows.Forms.TextBox; $txtIp.Location = Pt 250 9; $txtIp.Width = 140
    $btnRun = New-Button 'Run diagnosis' 410 8 130
    $btnSave = New-Button 'Save report' 550 8 120
    foreach ($c in @($lblIp, $txtIp, $btnRun, $btnSave)) { [void]$pTop.Controls.Add($c) }
    foreach ($c in @($gridF, $pBottom, $banner, $pTop)) { [void]$tabDiag.Controls.Add($c) }

    function Show-FindingDetail {
        $row = Get-SelectedRow $gridF
        $btnFix.Enabled = $false
        if (-not $row) { return }
        $fd = $script:Findings[[int]$row.Cells['Idx'].Value]
        $t = "$($fd.Severity)  -  $($fd.Title)`r`n`r`n$($fd.Detail)"
        if ($fd.FixText) { $t += "`r`n`r`nWhat to do:`r`n$($fd.FixText)" }
        $detail.Text = $t
        if ($fd.FixId) { $btnFix.Enabled = $true; $btnFix.Text = if (Get-FixPlan $fd.FixId $fd.FixArg) { 'Fix this...' } else { 'How to fix...' } }
    }
    $gridF.Add_SelectionChanged({ Show-FindingDetail })

    function Start-Diagnosis {
        $ip = $txtIp.Text.Trim()
        $tmp = $null
        if ($ip -and -not [System.Net.IPAddress]::TryParse($ip, [ref]$tmp)) {
            [void][System.Windows.Forms.MessageBox]::Show("'$ip' is not a valid IP address. Example: 192.168.1.20", 'SMB Doctor'); return
        }
        $ctx = Get-DiagnosticContext -ClientIp $ip -OnProgress { param($t) Set-Status $t }
        Set-Status 'Analysing...'
        $script:Findings = @(Get-Findings $ctx)
        $script:RootCause = Get-RootCause $script:Findings
        $rows = for ($i = 0; $i -lt $script:Findings.Count; $i++) {
            $x = $script:Findings[$i]
            [pscustomobject]@{ Status = $x.Severity; Finding = $x.Title; Details = $x.Detail; Idx = $i }
        }
        Set-GridData -Grid $gridF -Rows $rows -Columns @('Status', 'Finding', 'Details', 'Idx') -Hidden @('Idx') -Colorize { param($r) $script:Colors["$($r.Cells['Status'].Value)"] }
        $gridF.Columns['Status'].FillWeight = 8; $gridF.Columns['Finding'].FillWeight = 35; $gridF.Columns['Details'].FillWeight = 57
        $banner.Text = $script:RootCause.Text
        $banner.BackColor = $script:Colors[$script:RootCause.Level]
        Set-Status "Diagnosis finished at $(Get-Date -Format 'HH:mm:ss')"
        Show-FindingDetail
    }
    $btnRun.Add_Click({ Invoke-Ui { Start-Diagnosis } })

    $btnSave.Add_Click({ Invoke-Ui {
        if (-not $script:RootCause) { [void][System.Windows.Forms.MessageBox]::Show('Run the diagnosis first.', 'SMB Doctor'); return }
        $text = Format-Report $script:Findings $script:RootCause $txtIp.Text.Trim()
        $path = Join-Path ([Environment]::GetFolderPath('Desktop')) ("SMB-Doctor-Report-{0:yyyyMMdd-HHmm}.txt" -f (Get-Date))
        Set-Content -Path $path -Value $text -Encoding UTF8
        [System.Windows.Forms.Clipboard]::SetText($text)
        [void][System.Windows.Forms.MessageBox]::Show("Saved to your Desktop and copied to the clipboard:`r`n$path", 'SMB Doctor')
    } })

    $btnFix.Add_Click({ Invoke-Ui {
        $row = Get-SelectedRow $gridF
        if (-not $row) { return }
        $fd = $script:Findings[[int]$row.Cells['Idx'].Value]
        $plan = Get-FixPlan $fd.FixId $fd.FixArg
        if (-not $plan) { Show-TextDialog "How to fix: $($fd.Title)" "$($fd.Detail)`r`n`r`n$($fd.FixText)"; return }
        $msg = "$($plan.Title)`r`n`r`nThis will run:`r`n  " + ($plan.Commands -join "`r`n  ")
        if ($plan.Warning) { $msg += "`r`n`r`nNote: $($plan.Warning)" }
        $msg += "`r`n`r`nContinue?"
        if ([System.Windows.Forms.MessageBox]::Show($msg, 'Apply fix', 'YesNo', 'Question') -ne 'Yes') { return }
        $result = Invoke-Fix $fd.FixId $fd.FixArg
        [void][System.Windows.Forms.MessageBox]::Show("$result`r`n`r`n(Logged in $(Join-Path (Get-DataDir) 'actions.log'))", 'Fix applied')
        Start-Diagnosis
    } })

    # ---------------- tab 2: Connected now ----------------
    $tabConn = New-Object System.Windows.Forms.TabPage 'Connected now'
    $gridS = New-Grid; $gridS.AutoSizeRowsMode = 'DisplayedCells'
    $gridO = New-Grid; $gridO.AutoSizeRowsMode = 'DisplayedCells'
    $gridA = New-Grid; $gridA.AutoSizeRowsMode = 'DisplayedCells'
    $gbO = New-Object System.Windows.Forms.GroupBox; $gbO.Text = 'Files they have open right now'; $gbO.Dock = 'Fill'; [void]$gbO.Controls.Add($gridO)
    $gbA = New-Object System.Windows.Forms.GroupBox; $gbA.Text = 'What the selected person can reach (estimate from local groups)'; $gbA.Dock = 'Fill'; [void]$gbA.Controls.Add($gridA)
    $tl = New-Object System.Windows.Forms.TableLayoutPanel; $tl.Dock = 'Bottom'; $tl.Height = 280; $tl.ColumnCount = 2; $tl.RowCount = 1
    [void]$tl.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 45)))
    [void]$tl.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 55)))
    [void]$tl.Controls.Add($gbO, 0, 0); [void]$tl.Controls.Add($gbA, 1, 0)
    $pc = New-TopBar
    $btnRefresh = New-Button 'Refresh' 8 8 90
    $chkAuto = New-Object System.Windows.Forms.CheckBox; $chkAuto.Text = 'Auto-refresh (5 s)'; $chkAuto.Location = Pt 108 11; $chkAuto.AutoSize = $true
    $btnKick = New-Button 'Disconnect selected' 250 8 150
    $lblConn = New-Object System.Windows.Forms.Label; $lblConn.Location = Pt 415 13; $lblConn.AutoSize = $true
    foreach ($c in @($btnRefresh, $chkAuto, $btnKick, $lblConn)) { [void]$pc.Controls.Add($c) }
    foreach ($c in @($gridS, $tl, $pc)) { [void]$tabConn.Controls.Add($c) }

    function Update-Access {
        $row = Get-SelectedRow $gridS
        if (-not $row) { Set-GridData -Grid $gridA -Rows @() -Columns @('Share', 'Folder', 'Share permission', 'Folder permission', 'Effective'); return }
        $user = "$($row.Cells['User'].Value)"
        $tokens = Get-UserTokenSids -UserName $user -GroupMap $script:GroupMap
        if (-not $tokens) {
            Set-GridData -Grid $gridA -Rows @([pscustomobject]@{ Share = "Could not match '$user' to a Windows account on this PC"; Folder = ''; 'Share permission' = ''; 'Folder permission' = ''; Effective = '' }) -Columns @('Share', 'Folder', 'Share permission', 'Folder permission', 'Effective')
            return
        }
        $rows = @(foreach ($s in $script:ShareCache) {
            $sl = Get-ShareLevel $tokens $s.ShareAces
            $nlv = if ($s.Exists) { Get-NtfsLevel $tokens $s.NtfsAces } else { 0 }
            $eff = [Math]::Min($sl, $nlv)
            [pscustomobject]@{ Share = $s.Name; Folder = $s.Path; 'Share permission' = $script:LevelName[$sl]; 'Folder permission' = $script:LevelName[$nlv]; Effective = $script:LevelName[$eff] }
        })
        if (($tokens -contains 'S-1-5-32-544') -and $script:AdminShares.Count -gt 0) {
            $rows += [pscustomobject]@{ Share = ($script:AdminShares -join ', '); Folder = 'whole drives (hidden admin shares)'; 'Share permission' = 'Full'; 'Folder permission' = 'Full'; Effective = 'Full' }
        }
        Set-GridData -Grid $gridA -Rows $rows -Columns @('Share', 'Folder', 'Share permission', 'Folder permission', 'Effective') -Colorize { param($r) $script:Colors["$($r.Cells['Effective'].Value)"] }
    }
    $gridS.Add_SelectionChanged({ try { Update-Access } catch {} })

    function Update-Connected {
        param([switch]$Full)
        if ($Full -or $script:ShareCache.Count -eq 0) {
            Set-Status 'Reading shares and permissions...'
            $script:ShareCache = @(Get-ShareInfo); $script:AdminShares = @(Get-AdminShareNames); $script:GroupMap = Get-LocalGroupMap
            if ($Full) { try { foreach ($e in (Get-LogonEvents -Days 7 -Max 400)) { if ($e.Result -eq 'Success' -and $e.Device) { $script:IpToDevice[$e.From] = $e.Device } } } catch {} }
        }
        $selId = ''
        $cur = Get-SelectedRow $gridS
        if ($cur) { $selId = "$($cur.Cells['SessionId'].Value)" }
        $sessions = @(Get-SessionInfo)
        $rows = @($sessions | ForEach-Object {
            $type = ''
            if ($_.User -like '*\Guest') { $type = 'GUEST - no password' }
            elseif ($_.RandomMac) { $type = 'Phone/tablet-like (private MAC)' }
            [pscustomobject]@{
                Client = $_.Client; Device = $script:IpToDevice[$_.Client]; User = $_.User; Type = $type; MAC = $_.MAC
                Dialect = $_.Dialect; Opens = $_.Opens; 'Idle (s)' = $_.IdleSec; 'Connected (s)' = $_.ConnectedSec; SessionId = $_.SessionId
            }
        })
        Set-GridData -Grid $gridS -Rows $rows -Columns @('Client', 'Device', 'User', 'Type', 'MAC', 'Dialect', 'Opens', 'Idle (s)', 'Connected (s)', 'SessionId') -Colorize { param($r) if ("$($r.Cells['Type'].Value)" -like 'GUEST*') { $script:Colors.WARN } }
        if ($selId) { foreach ($r in $gridS.Rows) { if ("$($r.Cells['SessionId'].Value)" -eq $selId) { $r.Selected = $true; break } } }
        $files = @(Get-OpenFileInfo | ForEach-Object { [pscustomobject]@{ User = $_.User; Client = $_.Client; File = $_.Path; Locks = $_.Locks } })
        Set-GridData -Grid $gridO -Rows $files -Columns @('User', 'Client', 'File', 'Locks')
        $lblConn.Text = "$($sessions.Count) connection(s), $($files.Count) open file(s) - updated $(Get-Date -Format 'HH:mm:ss')"
        Update-Access
        Set-Status 'Ready'
    }
    $btnRefresh.Add_Click({ Invoke-Ui { Update-Connected -Full } })
    $btnKick.Add_Click({ Invoke-Ui {
        $row = Get-SelectedRow $gridS
        if (-not $row) { return }
        $who = "$($row.Cells['User'].Value) from $($row.Cells['Client'].Value)"
        if ([System.Windows.Forms.MessageBox]::Show("Disconnect $who ?`r`nThey can reconnect unless you also change the share permissions or password.", 'Disconnect', 'YesNo', 'Question') -ne 'Yes') { return }
        Close-SmbSession -SessionId ([uint64]$row.Cells['SessionId'].Value) -Force -Confirm:$false
        Write-ActionLog "DISCONNECT session $($row.Cells['SessionId'].Value) ($who)"
        Update-Connected
    } })
    $timer = New-Object System.Windows.Forms.Timer; $timer.Interval = 5000
    $timer.Add_Tick({ if ($chkAuto.Checked -and $tabs.SelectedTab -eq $tabConn) { try { Update-Connected } catch { Set-Status "Refresh failed: $($_.Exception.Message)" } } })
    $timer.Start()

    # ---------------- tab 3: History ----------------
    $tabHist = New-Object System.Windows.Forms.TabPage 'Who connected (history)'
    $gridH = New-Grid; $gridH.AutoSizeRowsMode = 'DisplayedCells'
    $ph = New-TopBar
    $lblDays = New-Object System.Windows.Forms.Label; $lblDays.Text = 'Look back (days):'; $lblDays.AutoSize = $true; $lblDays.Location = Pt 8 13
    $numDays = New-Object System.Windows.Forms.NumericUpDown; $numDays.Location = Pt 120 9; $numDays.Width = 60; $numDays.Minimum = 1; $numDays.Maximum = 30; $numDays.Value = 7
    $chkFail = New-Object System.Windows.Forms.CheckBox; $chkFail.Text = 'Only refused logins'; $chkFail.Location = Pt 195 11; $chkFail.AutoSize = $true
    $btnHist = New-Button 'Load history' 345 8 120
    foreach ($c in @($lblDays, $numDays, $chkFail, $btnHist)) { [void]$ph.Controls.Add($c) }
    foreach ($c in @($gridH, $ph)) { [void]$tabHist.Controls.Add($c) }
    $btnHist.Add_Click({ Invoke-Ui {
        Set-Status 'Reading the Security log...'
        $ev = @(Get-LogonEvents -Days ([int]$numDays.Value) -Max 800 | Sort-Object Time -Descending)
        if ($chkFail.Checked) { $ev = @($ev | Where-Object { $_.Result -eq 'FAILED' }) }
        $rows = @($ev | ForEach-Object { [pscustomobject]@{ Time = $_.Time.ToString('yyyy-MM-dd HH:mm:ss'); Result = $_.Result; User = $_.User; From = $_.From; Device = $_.Device; Auth = $_.Auth; Note = $_.Reason } })
        Set-GridData -Grid $gridH -Rows $rows -Columns @('Time', 'Result', 'User', 'From', 'Device', 'Auth', 'Note') -Colorize { param($r) if ($r.Cells['Result'].Value -eq 'FAILED') { $script:Colors.FAIL } elseif ("$($r.Cells['Note'].Value)" -like 'Guest*') { $script:Colors.WARN } }
        Set-Status "$($rows.Count) event(s). Needs Windows login auditing (on by default)."
    } })

    # ---------------- tab 4: Shares & exposure ----------------
    $tabSh = New-Object System.Windows.Forms.TabPage 'Shares & exposure'
    $gridSh = New-Grid
    $psh = New-TopBar
    $btnSh = New-Button 'Refresh' 8 8 90
    $btnOpen = New-Button 'Open folder' 108 8 110
    $btnPrev = New-Button 'Preview contents' 228 8 130
    foreach ($c in @($btnSh, $btnOpen, $btnPrev)) { [void]$psh.Controls.Add($c) }
    foreach ($c in @($gridSh, $psh)) { [void]$tabSh.Controls.Add($c) }
    $btnSh.Add_Click({ Invoke-Ui {
        Set-Status 'Reading shares...'
        $guestOn = $false
        try { $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }; $guestOn = [bool]$g.Enabled } catch {}
        $script:ShareCache = @(Get-ShareInfo)
        $rows = @($script:ShareCache | ForEach-Object {
            $risks = @(Get-ShareRisks $_ $guestOn)
            [pscustomobject]@{ Share = $_.Name; Folder = $_.Path; Exists = $_.Exists; 'Share permissions' = (Format-ShareAclSummary $_.ShareAces); 'Folder permissions' = (Format-NtfsSummary $_.NtfsAces); Warnings = ($risks -join '; ') }
        })
        Set-GridData -Grid $gridSh -Rows $rows -Columns @('Share', 'Folder', 'Exists', 'Share permissions', 'Folder permissions', 'Warnings') -Colorize { param($r) if ("$($r.Cells['Warnings'].Value)") { $script:Colors.WARN } }
        Set-Status 'Ready'
    } })
    $btnOpen.Add_Click({ Invoke-Ui { $r = Get-SelectedRow $gridSh; if ($r -and (Test-Path -LiteralPath "$($r.Cells['Folder'].Value)")) { Start-Process explorer.exe "$($r.Cells['Folder'].Value)" } } })
    $btnPrev.Add_Click({ Invoke-Ui {
        $r = Get-SelectedRow $gridSh
        if (-not $r) { return }
        $p = "$($r.Cells['Folder'].Value)"
        $items = @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | Select-Object -First 300)
        $t = "Top level of $p (first 300 entries) - this is what a person with access can see:`r`n`r`n" + ((@($items | ForEach-Object { $k = if ($_.PSIsContainer) { '[folder]' } else { '[file]  ' }; "$k $($_.Name)" })) -join "`r`n")
        Show-TextDialog "Contents of $($r.Cells['Share'].Value)" $t
    } })

    # ---------------- wiring ----------------
    foreach ($t in @($tabDiag, $tabConn, $tabHist, $tabSh)) { [void]$tabs.TabPages.Add($t) }
    $tabs.Add_SelectedIndexChanged({
        if ($tabs.SelectedTab -eq $tabConn -and $script:ShareCache.Count -eq 0) { Invoke-Ui { Update-Connected -Full } }
        elseif ($tabs.SelectedTab -eq $tabSh -and $gridSh.Rows.Count -eq 0) { $btnSh.PerformClick() }
    })
    $form.Add_FormClosed({ $timer.Stop(); $timer.Dispose() })
    [void]$form.ShowDialog()
}

# =====================================================================================
# entry point (skipped when the tests dot-source this file)
# =====================================================================================
if (-not $script:LibraryMode) {
    try {
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin -and -not $NoElevate) {
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$PSCommandPath`""
            exit
        }
        Start-SmbDoctorUi
    } catch {
        Write-CrashLog $_
        try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show("SMB Doctor could not start:`r`n$($_.Exception.Message)`r`n`r`nDetails: $(Join-Path (Get-DataDir) 'crash.log')", 'SMB Doctor') } catch {}
        exit 1
    }
}
