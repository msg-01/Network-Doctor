# Network Doctor - PC test (Windows PowerShell 5.1 or newer).
# READ-ONLY. The only thing that can change a setting is the optional "audit round trip" at the end of the
# administrator run: it asks you to type YES first, then puts the setting back and checks that it did.
# Nothing is sent anywhere. Everything is written to a folder on your Desktop and zipped for you.
param(
    [string]$OutDir = '',
    [switch]$Admin,         # internal: this is the second (administrator) run
    [switch]$NoElevate,     # do not offer the administrator run
    [switch]$NoPrompt,      # never wait for a key (automatic tests)
    [switch]$RoundTripYes,  # run the audit round trip without asking (automatic tests)
    [switch]$AssumeAdminForTest  # automatic tests only
)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Root = $PSScriptRoot
if (-not $Root) { $Root = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Driver = Join-Path $Root 'driver'
$FwGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'
$ProductVirtualRule = 'VMware|VirtualBox|Hyper-V|vEthernet|TAP-|WSL|Loopback|VPN|Tunnel|Wintun|WireGuard|Tailscale|ZeroTier|NordLynx|OpenVPN|AnyConnect|Hamachi|Npcap|Teredo|ISATAP|Bluetooth'   # the rule in driver\winlib.ps1 (Get-NetworkInfo)
$IsWin = ($PSVersionTable.PSVersion.Major -lt 6) -or ($IsWindows -eq $true)
$PsExe = if ($IsWin) { 'powershell.exe' } else { 'pwsh' }

function Test-Elevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
$Elevated = (Test-Elevated) -or $AssumeAdminForTest
$Mode = if ($Elevated) { 'admin' } else { 'normal' }

$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not $OutDir) {
    $desk = [Environment]::GetFolderPath('Desktop')
    if (-not $desk -or -not (Test-Path -LiteralPath $desk)) { $desk = $Root }
    $OutDir = Join-Path $desk ('Network-Doctor-PC-Test-' + $Stamp)
}
$Out = Join-Path $OutDir $Mode
$Raw = Join-Path $Out 'raw'
New-Item -ItemType Directory -Force -Path $Raw | Out-Null
$ReportFile = Join-Path $Out 'report.txt'
$script:Summary = New-Object System.Collections.ArrayList
$script:N = 0

function W([string]$s) { $s | Out-File -FilePath $ReportFile -Append -Encoding UTF8; Write-Host $s }
function Note([string]$s) { [void]$script:Summary.Add($s); W ('  >> ' + $s) }
function Save-Raw([string]$name, [string]$text) {
    $script:N++
    $f = Join-Path $Raw ('{0:00}-{1}.txt' -f $script:N, $name)
    $text | Out-File -FilePath $f -Encoding UTF8
    return $f
}
function Probe([string]$name, [scriptblock]$body) {
    W ''; W ('== ' + $name + ' ==')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $txt = ''
    try { $r = & $body; $txt = ($r | Out-String).TrimEnd() }
    catch { $txt = 'ERROR: ' + $_.Exception.Message + "`r`n  id: " + $_.FullyQualifiedErrorId }
    $sw.Stop()
    [void](Save-Raw $name $txt)
    W ('  (' + $sw.ElapsedMilliseconds + ' ms)')
    if ($txt) { W $txt }
}
function Invoke-Native([string]$exe, [string[]]$a) {
    $lines = @(& $exe @a 2>&1 | ForEach-Object { "$_" })
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Text = ($lines -join "`r`n") }
}
# Reads the 0..3 audit value (1 = success, 2 = failure) from auditpol text. Tries the numeric column first, then English words.
function Convert-AuditText([string]$text, [string]$guid) {
    $lines = @($text -split "`r?`n" | Where-Object { $_.Trim() })
    if ($lines.Count -lt 2) { return $null }
    $h = @($lines[0] -split ',' | ForEach-Object { $_.Trim() })
    $row = $null
    foreach ($l in $lines | Select-Object -Skip 1) { if ($l -match [regex]::Escape($guid)) { $row = $l; break } }
    if (-not $row) { $row = $lines[-1] }
    $v = @($row -split ',' | ForEach-Object { $_.Trim() })
    for ($i = 0; $i -lt $h.Count; $i++) {
        if ($h[$i] -eq 'Setting Value' -and $i -lt $v.Count) { $n = 0; if ([int]::TryParse($v[$i], [ref]$n)) { return $n } }
    }
    for ($i = 0; $i -lt $h.Count; $i++) {
        if ($h[$i] -eq 'Inclusion Setting' -and $i -lt $v.Count) {
            $t = $v[$i]
            if ($t -match 'Success and Failure') { return 3 }
            if ($t -match 'Success') { return 1 }
            if ($t -match 'Failure') { return 2 }
            if ($t -match 'No Auditing') { return 0 }
        }
    }
    return $null
}
function Invoke-Driver([string]$action, [string]$a1 = '') {
    $err = Join-Path $Raw ('driver-' + $action + '-' + $a1 + '.stderr.txt')
    $args2 = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Driver 'windriver.ps1'), '-Lib', (Join-Path $Driver 'winlib.ps1'), '-Action', $action)
    if ($a1) { $args2 += @('-A1', $a1) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $o = @(& $PsExe @args2 2>$err | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $sw.Stop()
    $e = ''
    if (Test-Path -LiteralPath $err) { $e = (Get-Content -LiteralPath $err -Raw -ErrorAction SilentlyContinue) }
    return [pscustomobject]@{ Ms = $sw.ElapsedMilliseconds; ExitCode = $code; Text = ($o -join "`n"); Err = $e }
}

W 'Network Doctor - PC test'
W ('Mode: ' + $Mode + '   started ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
W ('Output folder: ' + $Out)
if (-not $Elevated) { W 'This is the NORMAL (not administrator) run. An administrator run follows at the end.' }

$LibLoaded = $false
try { . (Join-Path $Driver 'winlib.ps1'); $LibLoaded = $true } catch { W ('Could not load driver\winlib.ps1: ' + $_.Exception.Message) }

# ---------------------------------------------------------------- system
Probe 'system' {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    'Computer: ' + $env:COMPUTERNAME
    'Windows: ' + $os.Caption + ' build ' + $os.BuildNumber + ' (' + $os.OSArchitecture + ')'
    'Windows language: ' + (Get-UICulture).Name + '   format: ' + (Get-Culture).Name
    'PowerShell: ' + $PSVersionTable.PSVersion + ' (' + $PSVersionTable.PSEdition + ')'
    'Running as administrator: ' + $Elevated
    Get-ExecutionPolicy -List | Out-String
}

# ---------------------------------------------------------------- audit setting: what does auditpol really print?  (audit issues H1, H2)
Probe 'auditpol-get-r-by-guid' {
    $r = Invoke-Native 'auditpol' @('/get', ('/subcategory:' + $FwGuid), '/r')
    'exit code: ' + $r.ExitCode
    $r.Text
    $lines = @($r.Text -split "`r?`n" | Where-Object { $_.Trim() })
    if ($lines.Count -ge 1) {
        Note ('auditpol /get /r header: ' + $lines[0])
        Note ('column "Setting Value" present in /get /r: ' + [bool]($lines[0] -match 'Setting Value'))
    } else { Note 'auditpol /get /r printed nothing' }
    if ($lines.Count -ge 2) {
        $last = ($lines[-1] -split ',')[-1].Trim()
        $conv = 'cannot convert'
        try { $conv = [string][int]$last } catch { }
        Note ('Reading the LAST column of this output (what versions up to 3.0.2 did) gives [' + $last + '] = ' + $conv + '; the real value by text/number is ' + (Convert-AuditText $r.Text $FwGuid))
    }
}
Probe 'auditpol-get-by-name-plain-text' {
    $r = Invoke-Native 'auditpol' @('/get', '/subcategory:Filtering Platform Connection')
    'exit code: ' + $r.ExitCode
    $r.Text
}
Probe 'auditpol-backup-format' {
    $f = Join-Path $env:TEMP ('networkdoctor-pctest-' + [guid]::NewGuid().ToString('N') + '.csv')
    $r = Invoke-Native 'auditpol' @('/backup', ('/file:' + $f))
    'exit code: ' + $r.ExitCode + '  ' + $r.Text
    if (Test-Path -LiteralPath $f) {
        $all = @(Get-Content -LiteralPath $f)
        'header: ' + $all[0]
        $row = $all | Where-Object { $_ -match [regex]::Escape($FwGuid) } | Select-Object -First 1
        'row for Filtering Platform Connection: ' + $row
        Note ('auditpol /backup header: ' + $all[0])
        Note ('/backup row: ' + $row + '  -> numeric value ' + (Convert-AuditText ($all[0] + "`n" + $row) $FwGuid))
        Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    } else { Note 'auditpol /backup produced no file (normal in the non-administrator run)' }
}
Probe 'what-the-tool-itself-reads-for-audit' {
    if ($LibLoaded) {
        $v = Get-FirewallAuditEnabled
        'Get-FirewallAuditEnabled (the Check page uses this): ' + $v
        $n = $null
        if (Get-Command Get-FwAuditState -ErrorAction SilentlyContinue) { $n = Get-FwAuditState; 'Get-FwAuditState (number read from auditpol /backup): ' + $n }
        Note ('The Check page would say block logging is ON: ' + $v + $(if ($null -ne $n) { '   (number read from auditpol /backup: ' + $n + ')' } else { '' }))
    } else { 'library not loaded' }
}

# ---------------------------------------------------------------- sessions in this mode  (M4, M5)
Probe 'smb-sessions-and-open-files' {
    try {
        $s = @(Get-SmbSession -ErrorAction Stop)
        'Get-SmbSession OK: ' + $s.Count + ' session(s)'
        $s | Select-Object ClientComputerName, ClientUserName, NumOpens | Format-Table -AutoSize | Out-String
        Note ('Get-SmbSession in ' + $Mode + ' mode: OK, ' + $s.Count + ' session(s)')
    } catch {
        'Get-SmbSession FAILED: ' + $_.Exception.Message
        Note ('Get-SmbSession in ' + $Mode + ' mode FAILED: ' + $_.Exception.Message)
    }
    try {
        $o = @(Get-SmbOpenFile -ErrorAction Stop)
        'Get-SmbOpenFile OK: ' + $o.Count + ' open file(s)'
    } catch { 'Get-SmbOpenFile FAILED: ' + $_.Exception.Message }
}

# ---------------------------------------------------------------- shares incl. printers  (L9)
Probe 'smb-shares' {
    $all = @(Get-SmbShare -ErrorAction Stop)
    $all | Select-Object Name, ShareType, Special, Path | Format-Table -AutoSize | Out-String
    $odd = @($all | Where-Object { -not $_.Special -and "$($_.ShareType)" -ne 'FileSystemDirectory' })
    Note ('non-special shares that are NOT folders (printers etc.): ' + $odd.Count + $(if ($odd.Count) { ' -> ' + (($odd | ForEach-Object { $_.Name + ' [' + $_.ShareType + ']' }) -join ', ') } else { '' }))
}
Probe 'printers' {
    Get-Printer -ErrorAction Stop | Select-Object Name, Shared, ShareName | Format-Table -AutoSize | Out-String
}

# ---------------------------------------------------------------- adapters / VPN  (L1)
Probe 'network-adapters' {
    $rows = @()
    foreach ($c in @(Get-NetIPConfiguration -ErrorAction Stop)) {
        $up = ($c.NetAdapter.Status -eq 'Up')
        $ip = @($c.IPv4Address)[0].IPAddress
        $gw = @($c.IPv4DefaultGateway.NextHop) -join ','
        $virt = [bool]($c.InterfaceDescription -match $ProductVirtualRule)
        $rows += [pscustomobject]@{ Alias = $c.InterfaceAlias; Description = $c.InterfaceDescription; Up = $up; IPv4 = $ip; Gateway = $gw; VirtualByProductRule = $virt }
    }
    $rows | Format-Table -AutoSize | Out-String
    $offered = @($rows | Where-Object { $_.Up -and $_.IPv4 -and -not $_.VirtualByProductRule })
    Note ('addresses Network Doctor would offer on the phone card: ' + (($offered | ForEach-Object { $_.IPv4 + ' (' + $_.Description + ')' }) -join '; '))
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object Name, InterfaceAlias, NetworkCategory | Format-Table -AutoSize | Out-String
}

# ---------------------------------------------------------------- accounts  (M2)
Probe 'local-accounts' {
    $u = @(Get-LocalUser -ErrorAction Stop)
    $u | Select-Object Name, Enabled, PasswordRequired, PasswordLastSet, PrincipalSource | Format-Table -AutoSize | Out-String
    $en = @($u | Where-Object { $_.Enabled })
    $np = @($en | Where-Object { -not $_.PasswordRequired })
    $ms = @($en | Where-Object { "$($_.PrincipalSource)" -eq 'MicrosoftAccount' })
    Note ('enabled accounts: ' + (($en | ForEach-Object { $_.Name }) -join ', '))
    Note ('enabled accounts with PasswordRequired=False: ' + $np.Count + $(if ($np.Count) { ' -> ' + (($np | ForEach-Object { $_.Name }) -join ', ') } else { '' }))
    Note ('enabled Microsoft-account users (phone needs the e-mail address as user name): ' + $ms.Count + $(if ($ms.Count) { ' -> ' + (($ms | ForEach-Object { $_.Name }) -join ', ') } else { '' }))
    $lm = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue).LimitBlankPasswordUse
    'LimitBlankPasswordUse = ' + $lm
}

# ---------------------------------------------------------------- server settings, firewall, security log size
Probe 'smb-server-config' {
    Get-SmbServerConfiguration -ErrorAction Stop | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EncryptData | Format-List | Out-String
}
Probe 'firewall-file-sharing-rules' {
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction Stop | Select-Object Name, DisplayName, Enabled, Direction, Action, Profile | Format-Table -AutoSize | Out-String
}
Probe 'security-log-size' {
    $l = Get-WinEvent -ListLog Security -ErrorAction Stop
    'LogMode=' + $l.LogMode + '  MaxSizeMB=' + [math]::Round($l.MaximumSizeInBytes / 1MB, 1) + '  FileSizeMB=' + [math]::Round($l.FileSize / 1MB, 1) + '  Records=' + $l.RecordCount
    Note ('Security log: max ' + [math]::Round($l.MaximumSizeInBytes / 1MB, 1) + ' MB, now ' + [math]::Round($l.FileSize / 1MB, 1) + ' MB, ' + $l.RecordCount + ' records')
}

# ---------------------------------------------------------------- the tool's own PowerShell driver, with timings  (M5, M6, M7, Activity page)
if (Test-Path -LiteralPath (Join-Path $Driver 'windriver.ps1')) {
    foreach ($job in @(@('sessions', ''), @('history', '1'), @('history', '7'), @('facts', ''))) {
        $act = $job[0]; $arg = $job[1]
        Probe ('driver-' + $act + $(if ($arg) { '-' + $arg + 'd' } else { '' })) {
            $r = Invoke-Driver $act $arg
            [void](Save-Raw ('driver-' + $act + $arg + '-json') $r.Text)
            'exit code: ' + $r.ExitCode + '   time: ' + $r.Ms + ' ms   output: ' + $r.Text.Length + ' characters'
            if ($r.Err) { 'stderr: ' + $r.Err.Trim() }
            $j = $null
            try { $j = $r.Text | ConvertFrom-Json } catch { 'output is not valid JSON: ' + $_.Exception.Message }
            if ($j -and $j.error) { 'driver says: ' + $j.error; Note ('driver ' + $act + ' ' + $arg + ' in ' + $Mode + ' mode answered: ' + $j.error) }
            elseif ($j) {
                switch ($act) {
                    'sessions' { 'sessions: ' + @($j.sessions).Count + '   open files: ' + @($j.files).Count }
                    'history'  { 'login rows: ' + @($j.logons).Count }
                    'facts'    {
                        'networks: ' + @($j.networks).Count + '   shares: ' + @($j.shares).Count + '   accounts: ' + @($j.accounts).Count
                        'audit (block logging on): ' + $j.audit + '   blocked events 24h: ' + @($j.blocked).Count + '   logons 24h: ' + @($j.logons).Count
                        'wfp deny filters: ' + @($j.wfpDeny).Count + ' -> ' + ((@($j.wfpDeny) | ForEach-Object { $_.provider + ': ' + $_.name }) -join ' | ')
                        'errors: ' + ((@($j.errors)) -join ' || ')
                        Note ('tool facts: block logging reported = ' + $j.audit + ', errors = ' + @($j.errors).Count)
                    }
                }
            }
            Note ('driver ' + $act + ' ' + $arg + ' took ' + $r.Ms + ' ms (' + $Mode + ' mode)')
        }
    }
} else { W 'driver folder missing - skipped the driver timing tests' }

# ---------------------------------------------------------------- optional: does switching the audit setting on and off really work?  (H1, H2)
function Set-Audit([int]$v) {
    $s = 'disable'; if ($v -band 1) { $s = 'enable' }
    $f = 'disable'; if ($v -band 2) { $f = 'enable' }
    return (Invoke-Native 'auditpol' @('/set', ('/subcategory:' + $FwGuid), ('/success:' + $s), ('/failure:' + $f)))
}
if ($Elevated) {
    $go = $false
    if ($RoundTripYes) { $go = $true }
    elseif (-not $NoPrompt) {
        W ''
        W '== optional: audit round trip =='
        W 'This switches the Windows setting "Filtering Platform Connection" auditing ON, reads it back, then puts it back'
        W 'EXACTLY as it was and checks that. It is the same thing the phone test does. It changes nothing else.'
        $ans = Read-Host 'Type YES to run it, or press Enter to skip'
        if ($ans -eq 'YES') { $go = $true }
    }
    if ($go) {
        Probe 'audit-round-trip' {
            $g = Invoke-Native 'auditpol' @('/get', ('/subcategory:' + $FwGuid), '/r')
            $before = Convert-AuditText $g.Text $FwGuid
            'before (raw): ' + ($g.Text -replace "`r?`n", ' | ')
            if ($null -eq $before) {
                'Could not tell the current value, so NOTHING was changed.'
                Note 'audit round trip: skipped - could not read the current value (nothing changed)'
            } else {
                $changed = $false
                try {
                    $s1 = Set-Audit 3; $changed = $true
                    'set success+failure: exit ' + $s1.ExitCode + ' ' + $s1.Text
                    $g2 = Invoke-Native 'auditpol' @('/get', ('/subcategory:' + $FwGuid), '/r')
                    'during (raw): ' + ($g2.Text -replace "`r?`n", ' | ')
                    $mid = Convert-AuditText $g2.Text $FwGuid
                } finally {
                    if ($changed) { $s2 = Set-Audit $before; 'restore to ' + $before + ': exit ' + $s2.ExitCode + ' ' + $s2.Text }
                }
                $g3 = Invoke-Native 'auditpol' @('/get', ('/subcategory:' + $FwGuid), '/r')
                'after (raw): ' + ($g3.Text -replace "`r?`n", ' | ')
                $after = Convert-AuditText $g3.Text $FwGuid
                $same = ($g3.Text.Trim() -eq $g.Text.Trim())
                Note ('audit round trip: before=' + $before + ' during=' + $mid + ' after=' + $after + ' identical text again=' + $same)
                if (-not $same) {
                    'WARNING: the setting is not identical to before. To put it back by hand run (as administrator):'
                    ('  auditpol /set /subcategory:"' + $FwGuid + '" /success:' + $(if ($before -band 1) { 'enable' } else { 'disable' }) + ' /failure:' + $(if ($before -band 2) { 'enable' } else { 'disable' }))
                }
            }
        }
    }
}

# ---------------------------------------------------------------- summary + zip
$sumFile = Join-Path $Out 'SUMMARY.txt'
$lines = @('Network Doctor PC test - ' + $Mode + ' run - ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), '')
$lines += @($script:Summary | ForEach-Object { $_ })
$lines | Out-File -FilePath $sumFile -Encoding UTF8
W ''; W '==================== SUMMARY ===================='
foreach ($l in $lines) { W $l }

if ($Admin) {
    if (-not $NoPrompt) { [void](Read-Host 'Administrator run finished. Press Enter to close this window') }
    return
}

# normal run: offer the administrator run, then zip everything
if (-not $NoElevate -and -not $Elevated) {
    $go2 = $true
    if (-not $NoPrompt) {
        W ''
        $a = Read-Host 'Normal run finished. Press Enter to continue with the ADMINISTRATOR run (Windows will ask you), or type S to skip it'
        if ($a -match '^[sS]') { $go2 = $false }
    }
    if ($go2) {
        try {
            $q = [char]34
            $al = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ($q + $PSCommandPath + $q), '-OutDir', ($q + $OutDir + $q), '-Admin')
            Start-Process -FilePath $PsExe -Verb RunAs -ArgumentList $al -Wait
        } catch { W ('The administrator run did not start: ' + $_.Exception.Message) }
    }
}
function New-ZipForwardSlash([string]$srcDir, [string]$zipPath) {
    # Compress-Archive in Windows PowerShell 5.1 writes backslashes into the zip, which other tools cannot open properly
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    $fs = [System.IO.File]::Open($zipPath, [System.IO.FileMode]::Create)
    $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $base = (Resolve-Path -LiteralPath $srcDir).Path.TrimEnd('\', '/')
        foreach ($f in Get-ChildItem -LiteralPath $srcDir -Recurse -File) {
            $rel = ($f.FullName.Substring($base.Length).TrimStart('\', '/')) -replace '\\', '/'
            [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($za, $f.FullName, $rel, [System.IO.Compression.CompressionLevel]::Optimal)
        }
    } finally { $za.Dispose(); $fs.Dispose() }
}
$zip = $OutDir + '.zip'
try {
    New-ZipForwardSlash $OutDir $zip
    W ''; W ('DONE. Please send me this file: ' + $zip)
} catch { W ('Could not make the zip (' + $_.Exception.Message + '). Please zip the folder ' + $OutDir + ' by hand and send it.') }
