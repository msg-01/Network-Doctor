# Driver used by the Go program on Windows. It loads the collector library (winlib.ps1)
# and prints ONE json document for the requested action. Read-only except 'fix', 'disconnect', 'trace-*'.
param([string]$Lib, [string]$Action, [string]$A1 = '', [string]$A2 = '', [string]$A3 = '')
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. $Lib
$FwGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'

function J($o) { $o | ConvertTo-Json -Depth 8 -Compress }
function Iso($d) { if ($d) { ([datetime]$d).ToUniversalTime().ToString('o') } else { '' } }
function ShareShape($shares) {
    @($shares | ForEach-Object {
        [ordered]@{
            name = $_.Name; path = $_.Path; exists = [bool]$_.Exists
            shareAces = @($_.ShareAces | ForEach-Object { [ordered]@{ name = $_.Name; sid = $_.Sid; type = $_.Type; right = $_.Right } })
            ntfsAces = @($_.NtfsAces | ForEach-Object { [ordered]@{ name = $_.Name; sid = $_.Sid; type = $_.Type; mask = [int64]$_.Mask; inheritOnly = [bool]$_.InheritOnly } })
        }
    })
}
function Get-FwAuditValue {
    try {
        $lines = @(auditpol /get "/subcategory:$FwGuid" /r 2>$null | Where-Object { $_ -and $_.Trim() })
        if ($lines.Count -lt 2) { return 0 }
        [int](($lines[-1] -split ',')[-1].Trim())
    } catch { 0 }
}
function Set-FwAuditValue([int]$v) {
    $s = if ($v -band 1) { 'enable' } else { 'disable' }
    $f = if ($v -band 2) { 'enable' } else { 'disable' }
    auditpol /set "/subcategory:$FwGuid" "/success:$s" "/failure:$f" | Out-Null
}

switch ($Action) {
    'facts' {
        $c = Get-DiagnosticContext -ClientIp $A1
        J ([ordered]@{
            isAdmin = [bool]$c.IsAdmin
            networks = @($c.Networks | ForEach-Object { [ordered]@{ name = $_.Alias; ipv4 = $_.IPv4; prefix = [int]$_.Prefix; gateway = $_.Gateway; hasGateway = [bool]$_.HasGateway; category = $_.Category; profile = $_.Profile; virtual = [bool]$_.Virtual } })
            serverRunning = $c.ServerRunning
            listening = $c.Listening445
            shares = @(ShareShape $c.Shares)
            smb = [ordered]@{ smb2 = $c.SmbConfig.EnableSMB2Protocol; smb1 = $c.SmbConfig.EnableSMB1Protocol; sign = $c.SmbConfig.RequireSecuritySignature; enc = $c.SmbConfig.EncryptData }
            fwRules = @($c.FwRules | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; profile = $_.Profile; action = $_.Action } })
            fwProducts = @($c.FwProducts)
            wfpDeny = @($c.WfpDeny | ForEach-Object { [ordered]@{ provider = $_.Provider; name = $_.Name } })
            audit = $c.AuditEnabled
            blocked = @($c.Blocked | ForEach-Object { [ordered]@{ time = (Iso $_.Time); source = $_.Source } })
            logons = @($c.Logons | ForEach-Object { [ordered]@{ time = (Iso $_.Time); result = $_.Result; user = $_.User; from = $_.From; device = $_.Device; auth = $_.Auth; reason = $_.Reason } })
            accounts = @($c.Accounts | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; passwordRequired = [bool]$_.PasswordRequired; sid = $_.Sid } })
            policy = [ordered]@{ forceGuest = $c.Policy.ForceGuest; limitBlank = $c.Policy.LimitBlankPasswordUse; ntlm = $c.Policy.RestrictReceivingNTLMTraffic }
            errors = @($c.Errors)
        })
    }
    'shares' { J ([ordered]@{ shares = @(ShareShape @(Get-ShareInfo)) }) }
    'sessions' {
        J ([ordered]@{
            sessions = @(Get-SessionInfo | ForEach-Object { [ordered]@{ id = "$($_.SessionId)"; client = $_.Client; user = $_.User; mac = $_.MAC; randomMac = [bool]$_.RandomMac; dialect = $_.Dialect; opens = [int]$_.Opens; idle = [int64]$_.IdleSec; connected = [int64]$_.ConnectedSec } })
            files = @(Get-OpenFileInfo | ForEach-Object { [ordered]@{ id = "$($_.FileId)"; sessionId = "$($_.SessionId)"; user = $_.User; client = $_.Client; path = $_.Path } })
        })
    }
    'history' {
        J ([ordered]@{ logons = @(Get-LogonEvents -Days ([int]$A1) -Max 800 | ForEach-Object { [ordered]@{ time = (Iso $_.Time); result = $_.Result; user = $_.User; from = $_.From; device = $_.Device; auth = $_.Auth; reason = $_.Reason } }) })
    }
    'access' {
        $groups = Get-LocalGroupMap
        $tok = Get-UserTokenSids -UserName $A1 -GroupMap $groups
        J ([ordered]@{ tokens = [string[]]@($tok | Where-Object { $_ }); shares = @(ShareShape @(Get-ShareInfo)); adminShares = [string[]]@(Get-AdminShareNames) })
    }
    'disconnect' { Close-SmbSession -SessionId ([uint64]$A1) -Force -Confirm:$false -ErrorAction Stop; J ([ordered]@{ ok = $true }) }
    'fix' {
        $msg = switch ($A1) {
            'start-server' { Set-Service LanmanServer -StartupType Automatic -ErrorAction Stop; Start-Service LanmanServer -ErrorAction Stop; 'The Server service is running.' }
            'allow-smb-firewall' { Enable-SmbFirewallRule -Category $A2 }
            'net-private' {
                Set-NetConnectionProfile -InterfaceAlias $A2 -NetworkCategory Private -ErrorAction Stop
                $m = Enable-SmbFirewallRule -Category 'Private'
                "Network '$A2' is now Private. $m"
            }
            'enable-block-logging' {
                auditpol /set "/subcategory:$FwGuid" /failure:enable | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'auditpol failed' }
                'Firewall block logging is on.'
            }
            'disable-guest' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser -ErrorAction Stop; 'The Guest account is disabled.' }
            default { throw "Unknown fix '$A1'" }
        }
        J ([ordered]@{ message = ($msg -join ' ') })
    }
    'trace-start' {
        $orig = Get-FwAuditValue
        Set-FwAuditValue 3
        J ([ordered]@{ original = $orig; start = (Get-Date).ToUniversalTime().ToString('o') })
    }
    'trace-read' {
        $since = ([datetime]::Parse($A1, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $xp = "*[System[(EventID=5156 or EventID=5157 or EventID=5152) and TimeCreated[@SystemTime>='$since']]] and *[EventData[Data[@Name='DestPort']='445']]"
        $rows = foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 3000 -ErrorAction SilentlyContinue)) {
            $d = ConvertFrom-EventDataXml $e.ToXml()
            if ($d.Direction -ne '%%14592') { continue }
            [ordered]@{ id = [int]$e.Id; source = "$($d.SourceAddress)"; time = (Iso $e.TimeCreated) }
        }
        J ([ordered]@{ events = @($rows) })
    }
    'trace-stop' { Set-FwAuditValue ([int]$A1); J ([ordered]@{ ok = $true }) }
    default { throw "Unknown action '$Action'" }
}
