<#
  SMB-Diagnose.ps1
  Collects everything needed to work out why a Windows shared folder can't be
  opened from a phone. READ-ONLY: it changes nothing on the PC.

  Run in PowerShell as Administrator:
    powershell -ExecutionPolicy Bypass -File .\SMB-Diagnose.ps1 -PhoneIP 192.168.1.50

  -PhoneIP is optional. Find it on the phone: Settings > Wi-Fi > (your network) > IP address.
  Output: a report on your Desktop (SMB-Report-<date>.txt) - send me its contents.
#>
param([string]$PhoneIP = "")

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$report = New-Object System.Collections.Generic.List[string]
$flags  = New-Object System.Collections.Generic.List[string]
$since  = (Get-Date).AddDays(-3)
$outFile = Join-Path ([Environment]::GetFolderPath('Desktop')) ("SMB-Report-{0:yyyyMMdd-HHmm}.txt" -f (Get-Date))

# Windows logon failure codes -> plain English
$codes = @{
    '0xc000006d' = 'bad username or authentication failure'
    '0xc000006a' = 'wrong password'
    '0xc0000064' = 'username does not exist'
    '0xc0000072' = 'account disabled'
    '0xc000006e' = 'account restriction (e.g. blank password not allowed over network)'
    '0xc000015b' = 'user not granted network logon right'
    '0xc0000070' = 'workstation restriction'
    '0xc0000234' = 'account locked out'
    '0xc000006f' = 'outside allowed logon hours'
    '0xc0000071' = 'password expired'
    '0xc0000193' = 'account expired'
    '0xc0000224' = 'user must change password at next logon'
}

function Section($title, [scriptblock]$code) {
    $body = (& $code 2>&1 | Out-String -Width 220).TrimEnd()
    $text = "`r`n===== $title =====`r`n$body"
    $report.Add($text)
    Write-Host $text
}

function T($data) {
    $t = ($data | Format-Table -AutoSize | Out-String -Width 220).TrimEnd()
    if ($t) { $t } else { "(none / not available)" }
}

function ToInt($ip) {
    $b = [IPAddress]::Parse($ip).GetAddressBytes()
    [Array]::Reverse($b)
    [uint64][BitConverter]::ToUInt32($b, 0)
}

function InSubnet($ip, $net, $prefix) {
    $mask = [uint64]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $prefix))
    ((ToInt $ip) -band $mask) -eq ((ToInt $net) -band $mask)
}

function Ev($log, $max) {
    $e = @(Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents $max -ErrorAction SilentlyContinue)
    if ($e.Count -eq 0) { "(no events in the last 3 days, or this log is not available)"; return }
    foreach ($x in $e) {
        $m = ($x.Message -replace '\s+', ' ')
        if ($m.Length -gt 350) { $m = $m.Substring(0, 350) + '...' }
        "{0:yyyy-MM-dd HH:mm:ss} | ID {1} | {2}" -f $x.TimeCreated, $x.Id, $m
    }
}

Write-Host "Running SMB diagnostics... (takes about 30-60 seconds)" -ForegroundColor Cyan

# ---------------------------------------------------------------- 1
Section "1. SYSTEM" {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    "Computer     : $env:COMPUTERNAME"
    "Windows      : $($os.Caption) | $($cv.DisplayVersion) | build $($os.BuildNumber).$($cv.UBR)"
    "Last boot    : $($os.LastBootUpTime)"
    "Run as admin : $isAdmin"
    if (-not $isAdmin) { $flags.Add("Script was NOT run as Administrator - some checks were skipped. Re-run elevated.") }
}

# ---------------------------------------------------------------- 2
Section "2. NETWORK (IP, gateway, profile)" {
    foreach ($c in @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address })) {
        $dhcp = (Get-NetIPInterface -InterfaceIndex $c.InterfaceIndex -AddressFamily IPv4).Dhcp
        $cat  = $c.NetProfile.NetworkCategory
        "Adapter : $($c.InterfaceAlias) - $($c.InterfaceDescription)"
        "IPv4    : $($c.IPv4Address.IPAddress -join ', ')  /$($c.IPv4Address.PrefixLength -join ',')"
        "Gateway : $($c.IPv4DefaultGateway.NextHop -join ', ')   DHCP: $dhcp"
        "Profile : $($c.NetProfile.Name) = $cat"
        ""
        if ($cat -eq 'Public') { $flags.Add("Network '$($c.InterfaceAlias)' is set to PUBLIC - Windows blocks file sharing on Public. Set it to Private.") }
    }
    "--- All adapters (look for VPN / virtual adapters) ---"
    T (Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed)
    "--- Wi-Fi (if the PC is on Wi-Fi) ---"
    netsh wlan show interfaces | Select-String '^\s*(SSID|Band|Radio type|Channel|Signal)'
}

# ---------------------------------------------------------------- 3
Section "3. SHARES AND PERMISSIONS" {
    $all = @(Get-SmbShare)
    T ($all | Select-Object Name, Path, Special, EncryptData, FolderEnumerationMode)
    $user = @($all | Where-Object { -not $_.Special })
    if ($user.Count -eq 0) { $flags.Add("No user-created SMB shares exist on this PC.") }
    foreach ($s in $user) {
        ""
        "--- Share-level permissions: $($s.Name) ---"
        T (Get-SmbShareAccess -Name $s.Name | Select-Object AccountName, AccessControlType, AccessRight)
        "--- NTFS permissions: $($s.Path)  (path exists: $(Test-Path $s.Path)) ---"
        T ((Get-Acl $s.Path).Access | Select-Object IdentityReference, FileSystemRights, AccessControlType)
        if (-not (Test-Path $s.Path)) { $flags.Add("Shared folder path '$($s.Path)' does not exist (drive missing or folder renamed?).") }
    }
}

# ---------------------------------------------------------------- 4
Section "4. SMB SERVER SETTINGS (this PC as the server)" {
    $c = Get-SmbServerConfiguration
    "SMB1 enabled        : $($c.EnableSMB1Protocol)"
    "SMB2/3 enabled      : $($c.EnableSMB2Protocol)"
    "Require signing     : $($c.RequireSecuritySignature)"
    "Encrypt all data    : $($c.EncryptData)"
    "Reject unencrypted  : $($c.RejectUnencryptedAccess)"
    if (-not $c.EnableSMB2Protocol) { $flags.Add("SMB2/3 is DISABLED on the server.") }
    if ($c.RequireSecuritySignature) { $flags.Add("Server REQUIRES SMB signing - some phone apps cannot connect.") }
    if ($c.EncryptData) { $flags.Add("Server REQUIRES SMB encryption - some phone apps cannot connect.") }
}

# ---------------------------------------------------------------- 5
Section "5. LOGIN / ACCOUNT POLICY" {
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $msv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    "forceguest (1 = every network login is treated as Guest) : $($lsa.forceguest)"
    "LimitBlankPasswordUse (1 = blank-password accounts blocked over network) : $($lsa.LimitBlankPasswordUse)"
    "LmCompatibilityLevel (empty = default)                    : $($lsa.LmCompatibilityLevel)"
    "RestrictReceivingNTLMTraffic (2 = incoming NTLM blocked)  : $($msv.RestrictReceivingNTLMTraffic)"
    "RestrictAnonymous / EveryoneIncludesAnonymous             : $($lsa.restrictanonymous) / $($lsa.everyoneincludesanonymous)"
    "LocalAccountTokenFilterPolicy                             : $($pol.LocalAccountTokenFilterPolicy)"
    if ($lsa.forceguest -eq 1) { $flags.Add("'forceguest' = 1 (Guest-only sharing model) - username/password logins will not work.") }
    if ($msv.RestrictReceivingNTLMTraffic -eq 2) { $flags.Add("Incoming NTLM is BLOCKED by policy - phones log in with NTLM and will fail.") }

    ""
    "--- Local accounts ---"
    $users = @(Get-LocalUser)
    T ($users | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, LastLogon, PrincipalSource)
    "Logged-in user (whoami): $(whoami)"
    foreach ($u in ($users | Where-Object { $_.Enabled })) {
        if ($u.PasswordLastSet -and $u.PasswordLastSet -gt $since) {
            $flags.Add("Password of '$($u.Name)' changed in the last 3 days ($($u.PasswordLastSet)) - the phone may still be using the old one.")
        }
        if ((-not $u.PasswordRequired -or -not $u.PasswordLastSet) -and $lsa.LimitBlankPasswordUse -ne 0) {
            $flags.Add("Account '$($u.Name)' may have a BLANK password, and Windows blocks blank-password accounts over the network.")
        }
    }

    ""
    "--- User rights: who may / may not log in over the network ---"
    if ($isAdmin) {
        $tmp = Join-Path $env:TEMP "smb_rights.inf"
        secedit /export /cfg $tmp /areas USER_RIGHTS | Out-Null
        Get-Content $tmp | Where-Object { $_ -match 'SeNetworkLogonRight|SeDenyNetworkLogonRight' } | ForEach-Object {
            $parts = $_ -split '\s*=\s*', 2
            $names = $parts[1] -split ',' | ForEach-Object {
                $sid = $_.Trim().TrimStart('*')
                try { (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { $sid }
            }
            "$($parts[0]) : $($names -join ', ')"
        }
        Remove-Item $tmp -ErrorAction SilentlyContinue
    } else { "Skipped (needs Administrator)" }
}

# ---------------------------------------------------------------- 6
Section "6. SERVICES" {
    T (Get-Service -Name LanmanServer, LanmanWorkstation, FDResPub, fdPHost, SSDPSRV, upnphost, lmhosts, Dnscache, mpssvc -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType)
    if ((Get-Service LanmanServer -ErrorAction SilentlyContinue).Status -ne 'Running') { $flags.Add("The 'Server' service (LanmanServer) is not running.") }
}

# ---------------------------------------------------------------- 7
Section "7. PORT 445 (SMB)" {
    $l = @(Get-NetTCPConnection -LocalPort 445 -State Listen -ErrorAction SilentlyContinue)
    T ($l | Select-Object LocalAddress, LocalPort, State, OwningProcess)
    if ($l.Count -eq 0) { $flags.Add("Nothing is listening on TCP 445 - file sharing is not active.") }
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254)' } | Select-Object -ExpandProperty IPAddress)
    foreach ($ip in $ips) {
        $r = Test-NetConnection -ComputerName $ip -Port 445 -WarningAction SilentlyContinue
        "Self-test $ip port 445 reachable = $($r.TcpTestSucceeded)"
    }
}

# ---------------------------------------------------------------- 8
Section "8. WINDOWS FIREWALL" {
    T (Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction)
    "--- 'File and Printer Sharing (SMB-In)' rule ---"
    $rules = @(Get-NetFirewallRule -Name 'FPS-SMB-In-TCP' -ErrorAction SilentlyContinue)
    T ($rules | Select-Object DisplayName, Enabled, Profile, Action)
    if (@($rules | Where-Object { $_.Enabled -eq 'True' }).Count -eq 0) { $flags.Add("Firewall rule 'File and Printer Sharing (SMB-In)' is missing or disabled.") }
    ""
    "--- Enabled inbound BLOCK rules ---"
    $blk = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Block -ErrorAction SilentlyContinue | ForEach-Object {
        $pf = $_ | Get-NetFirewallPortFilter
        [pscustomobject]@{ Rule = $_.DisplayName; Profile = $_.Profile; Protocol = $pf.Protocol; LocalPort = ($pf.LocalPort -join ',') }
    })
    T $blk
}

# ---------------------------------------------------------------- 9
Section "9. THIRD-PARTY SECURITY SOFTWARE" {
    "Antivirus:"
    T (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object displayName)
    "Firewall products:"
    T (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | Select-Object displayName)
}

# ---------------------------------------------------------------- 10
Section "10. SLEEP / POWER" {
    powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE
    "--- Can Windows switch the network card off to save power? ---"
    T (Get-NetAdapterPowerManagement -ErrorAction SilentlyContinue | Select-Object Name, AllowComputerToTurnOffDevice)
}

# ---------------------------------------------------------------- 11
Section "11. RECENT WINDOWS UPDATES" {
    $hf = @(Get-HotFix | Sort-Object InstalledOn -Descending)
    T ($hf | Select-Object -First 8 HotFixID, Description, InstalledOn)
    $recent = @($hf | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-7) })
    if ($recent.Count -gt 0) { $flags.Add("Windows updates installed in the last 7 days: $(($recent | ForEach-Object HotFixID) -join ', ') - a likely trigger.") }
    ""
    "--- Update installs in the System log (last 14 days) ---"
    $u = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 10 -ErrorAction SilentlyContinue)
    if ($u.Count -eq 0) { "(none)" } else { $u | ForEach-Object { "{0:yyyy-MM-dd HH:mm} | {1}" -f $_.TimeCreated, ($_.Message -replace '\s+', ' ') } }
}

# ---------------------------------------------------------------- 12
Section "12. SMB SERVER LOGS (last 3 days)" {
    foreach ($log in 'Microsoft-Windows-SMBServer/Security', 'Microsoft-Windows-SMBServer/Operational', 'Microsoft-Windows-SMBServer/Connectivity') {
        "--- $log ---"
        Ev $log 25
    }
}

# ---------------------------------------------------------------- 13
Section "13. FAILED LOGONS (Security log, last 24h)" {
    if (-not $isAdmin) { "Skipped - needs Administrator"; return }
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 40 -ErrorAction SilentlyContinue)
    if ($ev.Count -eq 0) { "(no failed logons in the last 24h)"; return }
    foreach ($e in $ev) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        $st  = "$($d.Status)".ToLower()
        $sub = "$($d.SubStatus)".ToLower()
        $why = $codes[$sub]
        if (-not $why) { $why = $codes[$st] }
        $mark = ''
        if ($PhoneIP -and $d.IpAddress -eq $PhoneIP) { $mark = '   <<< PHONE' }
        "{0:MM-dd HH:mm:ss} | user={1} | from={2} | type={3} | status={4}/{5} | {6}{7}" -f $e.TimeCreated, $d.TargetUserName, $d.IpAddress, $d.LogonType, $d.Status, $d.SubStatus, $why, $mark
    }
}

# ---------------------------------------------------------------- 14
Section "14. SUCCESSFUL NETWORK LOGONS (Security log, last 24h)" {
    if (-not $isAdmin) { "Skipped - needs Administrator"; return }
    $xp = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]]] and *[EventData[Data[@Name='LogonType']='3']]"
    $ev = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 300 -ErrorAction SilentlyContinue)
    $rows = foreach ($e in $ev) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        if ($d.TargetUserName -like '*$' -or $d.TargetUserName -eq 'ANONYMOUS LOGON') { continue }
        if (-not $d.IpAddress -or $d.IpAddress -in '-', '::1', '127.0.0.1') { continue }
        $m = ''
        if ($PhoneIP -and $d.IpAddress -eq $PhoneIP) { $m = '<<< PHONE' }
        [pscustomobject]@{ Time = $e.TimeCreated.ToString('MM-dd HH:mm:ss'); User = $d.TargetUserName; From = $d.IpAddress; Auth = $d.AuthenticationPackageName; Phone = $m }
    }
    "Network logons that reached this PC (newest first, max 20):"
    T (@($rows) | Select-Object -First 20)
}

# ---------------------------------------------------------------- 15
if ($PhoneIP) {
    Section "15. PHONE REACHABILITY ($PhoneIP)" {
        "Ping from PC : $(Test-Connection -ComputerName $PhoneIP -Count 2 -Quiet)   (many phones ignore ping, so False is not conclusive)"
        "--- ARP entry for the phone ---"
        T (Get-NetNeighbor -IPAddress $PhoneIP -ErrorAction SilentlyContinue | Select-Object IPAddress, LinkLayerAddress, State, InterfaceAlias)
        $same = $false
        foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254)' })) {
            if (InSubnet $PhoneIP $a.IPAddress $a.PrefixLength) {
                $same = $true
                "Phone IS in the same subnet as PC adapter '$($a.InterfaceAlias)' ($($a.IPAddress)/$($a.PrefixLength))"
            }
        }
        if (-not $same) {
            "Phone is NOT in the same subnet as any PC adapter."
            $flags.Add("Phone IP $PhoneIP is on a DIFFERENT subnet from the PC (guest Wi-Fi, mobile data, VPN, or a second router?).")
        }
    }
}

# ---------------------------------------------------------------- summary
$summaryText = "===== AUTOMATIC FINDINGS ====="
if ($flags.Count -gt 0) { $summaryText += "`r`n" + (($flags | ForEach-Object { "[!] $_" }) -join "`r`n") }
else { $summaryText += "`r`n(nothing obviously wrong found - the full report below still has the details)" }

$final = $summaryText + "`r`n" + ($report -join "`r`n")
Set-Content -Path $outFile -Value $final -Encoding UTF8

Write-Host ""
Write-Host $summaryText -ForegroundColor Yellow
Write-Host ""
Write-Host "Full report saved to: $outFile" -ForegroundColor Green
Write-Host "Open it, copy everything, and paste it back to Claude." -ForegroundColor Green
