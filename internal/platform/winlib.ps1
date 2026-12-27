#requires -Version 5.1
<#
.SYNOPSIS
  Network Doctor - data collector for Windows. It is used only by the Go program (through windriver.ps1).

.DESCRIPTION
  This file READS Windows (network, shares, firewall, security software, event logs, sessions, accounts) and offers one
  fix helper. It decides nothing: what is wrong, the root cause and the advice are worked out in Go (internal/core),
  where they are tested. Until v3.0.1 this file also held the old stand-alone PowerShell tool (findings, fix plans,
  a WinForms window); the Go program never called that code and it was removed.
#>

$ErrorActionPreference = 'Continue'

# =====================================================================================
# Tables and small helpers (no Windows calls)
# =====================================================================================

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

# ---- access evaluation ------------------------------------------------------------

function ConvertTo-RightsMask {
    param($Rights)
    $i = [int]$Rights
    [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes($i), 0)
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

# =====================================================================================
# Collectors (thin wrappers around Windows cmdlets)
# =====================================================================================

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
            Virtual    = [bool]($c.InterfaceDescription -match 'VMware|VirtualBox|Hyper-V|vEthernet|TAP-|WSL|Loopback|VPN|Tunnel|Wintun|WireGuard|Tailscale|ZeroTier|NordLynx|OpenVPN|AnyConnect|Hamachi|Npcap|Teredo|ISATAP|Bluetooth')
        }
    }
}

function ConvertTo-SidString {
    param([string]$Name)
    try { (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
}

function Get-ShareInfo {
    foreach ($s in @(Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special -and "$($_.ShareType)" -eq 'FileSystemDirectory' })) {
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
    $n = [Guid]::NewGuid().ToString('N')   # a name nobody can guess: this runs with administrator rights
    $f = Join-Path $env:TEMP "networkdoctor_${n}_filters.xml"
    $s = Join-Path $env:TEMP "networkdoctor_${n}_state.xml"
    try {
        netsh wfp show filters file=$f | Out-Null
        netsh wfp show state file=$s | Out-Null
        Find-InboundSmbDenyFilters -FiltersXml (Get-Content -LiteralPath $f -Raw) -StateRaw (Get-Content -LiteralPath $s -Raw)
    } finally { Remove-Item $f, $s -ErrorAction SilentlyContinue }
}

$script:FwAuditGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'   # Audit "Filtering Platform Connection"

# The firewall audit setting ("Filtering Platform Connection"): a number 0..3 (1 = success, 2 = failure) or $null when it
# cannot be read. "auditpol /get /r" has NO number column (checked on a real Windows 10 PC, 2026-12-17: it prints
# "Inclusion Setting" as words, in the language of Windows), so the number is read from "auditpol /backup", which has a
# "Setting Value" column. Needs administrator rights.
function Get-FwAuditState {
    $f = Join-Path (Join-Path $env:SystemRoot 'Temp') ('networkdoctor-audit-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        $null = auditpol /backup "/file:$f" 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $f)) { return $null }
        $row = @(Get-Content -LiteralPath $f -ErrorAction Stop) | Where-Object { $_ -match [regex]::Escape($script:FwAuditGuid) } | Select-Object -First 1
        if (-not $row) { return $null }
        $n = 0
        if ([int]::TryParse((($row -split ',')[-1]).Trim(), [ref]$n) -and $n -ge 0 -and $n -le 3) { return $n }
        return $null
    } catch { return $null }
    finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}
# Sets the setting and THROWS when Windows refuses (not administrator, or a policy controls it).
function Set-FwAuditState([int]$Value) {
    $s = if ($Value -band 1) { 'enable' } else { 'disable' }
    $f = if ($Value -band 2) { 'enable' } else { 'disable' }
    $out = auditpol /set "/subcategory:$($script:FwAuditGuid)" "/success:$s" "/failure:$f" 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('Windows refused to change the firewall audit setting: ' + ((@($out) | ForEach-Object { "$_" }) -join ' ').Trim()) }
}
function Get-FirewallAuditEnabled {
    try {
        $v = Get-FwAuditState
        if ($null -eq $v) { return $null }
        return (($v -band 2) -ne 0)      # 2 = failure auditing on (blocked connections are failures)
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

# One slice of the Security log: logons over the network (type 3), newest first, between two ages (milliseconds).
function Get-LogonEventSlice {
    param([int64]$NewerThanMs, [int64]$OlderThanMs, [int]$Max)
    $xp = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) >= $NewerThanMs and timediff(@SystemTime) <= $OlderThanMs]]] and *[EventData[Data[@Name='LogonType']='3']]"
    @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $Max -ErrorAction SilentlyContinue)
}

# One event -> one row, or $null for noise (machine accounts, anonymous, local addresses).
function ConvertTo-LogonRow {
    param($Entry)
    $d = ConvertFrom-EventDataXml $Entry.ToXml()
    $ok = ($Entry.Id -eq 4624)
    $user = "$($d.TargetUserName)"; $ip = "$($d.IpAddress)"
    if ($ok -and (($user -like '*$') -or ($user -eq 'ANONYMOUS LOGON') -or (-not $ip) -or ($ip -in '-', '::1', '127.0.0.1'))) { return $null }
    $reason = ''
    if (-not $ok) { $reason = Get-LogonFailureText $d.Status $d.SubStatus }
    elseif ($user -eq 'Guest') { $reason = 'Guest login - no password needed' }
    [pscustomobject]@{
        Time = $Entry.TimeCreated; Result = $(if ($ok) { 'Success' } else { 'FAILED' })
        User = "$($d.TargetDomainName)\$user"; From = $ip; Device = "$($d.WorkstationName)"
        Auth = "$($d.AuthenticationPackageName)"; Reason = $reason
    }
}

# Real logons, newest first, at most $Max. The log is read ONE DAY AT A TIME (at most $PerDay events a day) and the noise
# is dropped before counting, so a day full of machine-account logons cannot push the real events of other days out.
function Get-LogonEvents {
    param([int]$Days = 1, [int]$Max = 600, [int]$PerDay = 5000)
    $day = [int64]86400000
    $found = 0
    for ($i = 0; ($i -lt $Days) -and ($found -lt $Max); $i++) {
        foreach ($entry in (Get-LogonEventSlice ($i * $day) (($i + 1) * $day) $PerDay)) {
            $row = ConvertTo-LogonRow $entry
            if ($null -eq $row) { continue }
            $row
            $found++
            if ($found -ge $Max) { break }
        }
    }
}

# Throws a plain message when the program has no administrator rights (instead of quietly returning an empty list).
function Assert-Admin([string]$What) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "$What needs full access (administrator rights)."
    }
}

function Get-SessionInfo {
    Assert-Admin 'Seeing who is connected'
    $neigh = @{}
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $neigh["$($n.IPAddress)"] = "$($n.LinkLayerAddress)" }
    foreach ($s in @(Get-SmbSession -ErrorAction Stop)) {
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
    Assert-Admin 'Seeing open files'
    foreach ($f in @(Get-SmbOpenFile -ErrorAction Stop)) {
        if ("$($f.Path)" -notmatch '^[A-Za-z]:\\') { continue }   # skip internal named pipes
        [pscustomobject]@{ FileId = $f.FileId; SessionId = $f.SessionId; Path = "$($f.Path)"; User = "$($f.ClientUserName)"; Client = "$($f.ClientComputerName)"; Locks = $f.Locks }
    }
}

function Get-AccountInfo {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        [pscustomobject]@{ Name = $u.Name; Enabled = [bool]$u.Enabled; PasswordRequired = [bool]$u.PasswordRequired; Sid = $u.SID.Value; Source = "$($u.PrincipalSource)"; Current = ($u.Name -eq $env:USERNAME) }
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

function Get-DiagnosticContext {
    param([string]$ClientIp = '')
    $errors = New-Object System.Collections.Generic.List[string]
    function Get-Safe { param([string]$Name, [scriptblock]$Body) try { & $Body } catch { $errors.Add("${Name}: $($_.Exception.Message)") } }

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $nets = @(Get-Safe 'network' { Get-NetworkInfo })
    $svc = Get-Safe 'service' { Get-Service LanmanServer -ErrorAction Stop }
    $shares = @(Get-Safe 'shares' { Get-ShareInfo })
    $listening = Get-Safe 'listening' { @(Get-NetTCPConnection -LocalPort 445 -State Listen -ErrorAction SilentlyContinue).Count -gt 0 }
    $smb = Get-Safe 'smbconfig' { Get-SmbServerConfiguration -ErrorAction Stop }
    $rules = @(Get-Safe 'firewall rules' { Get-SmbFirewallRules })
    $products = @(Get-Safe 'firewall products' { Get-FirewallProducts })
    $deny = @(); $audit = $null; $blocked = @(); $logons = @()
    if ($isAdmin) {
        $deny = @(Get-Safe 'wfp' { Get-WfpInboundSmbDenyFilters })
        $audit = Get-Safe 'audit' { Get-FirewallAuditEnabled }
        $blocked = @(Get-Safe 'blocked events' { Get-BlockedSmbEvents -Hours 24 })
        $logons = @(Get-Safe 'logon events' { Get-LogonEvents -Days 1 })
    }
    $accounts = @(Get-Safe 'accounts' { Get-AccountInfo })
    $policy = Get-Safe 'policy' { Get-SecurityPolicyInfo }

    [pscustomobject]@{
        Time = Get-Date; IsAdmin = $isAdmin; ClientIp = $ClientIp
        Networks = $nets
        ServerRunning = $(if ($svc) { "$($svc.Status)" -eq 'Running' } else { $null })
        Shares = $shares; Listening445 = $listening; SmbConfig = $smb
        FwRules = $rules; FwProducts = $products; WfpDeny = $deny; AuditEnabled = $audit
        Blocked = $blocked; Logons = $logons; Accounts = $accounts; Policy = $policy
        Errors = @($errors)
    }
}

# =====================================================================================
# The one fix helper (the Go program asks for it by name and logs it)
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
