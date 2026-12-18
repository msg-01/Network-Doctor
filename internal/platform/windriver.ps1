# Driver used by the Go program on Windows. It loads the collector library (winlib.ps1)
# and prints ONE json document for the requested action. Read-only except 'fix', 'disconnect', 'trace-*'.
param([string]$Lib, [string]$Action, [string]$A1 = '', [string]$A2 = '', [string]$A3 = '')
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
. $Lib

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

# Any failure is reported as ONE json line {"error":"..."} so the program can show a plain message.
try {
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
            accounts = @($c.Accounts | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; passwordRequired = [bool]$_.PasswordRequired; sid = $_.Sid; source = $_.Source; current = [bool]$_.Current } })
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
        Assert-Admin 'Reading the login history'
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
                $cur = Get-FwAuditState
                if ($null -eq $cur) { $cur = 0 }
                Set-FwAuditState ($cur -bor 2)
                if ((Get-FwAuditState) -band 2) { 'Firewall block logging is on.' } else { throw 'Windows did not keep the firewall audit setting (a policy may control it).' }
            }
            'disable-guest' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser -ErrorAction Stop; 'The Guest account is disabled.' }
            default { throw "Unknown fix '$A1'" }
        }
        J ([ordered]@{ message = ($msg -join ' ') })
    }
    'trace-start' {
        Assert-Admin 'The phone test'
        $orig = Get-FwAuditState
        if ($null -eq $orig) { throw 'Could not read the current firewall audit setting, so the test was not started.' }
        Set-FwAuditState 3
        if ((Get-FwAuditState) -ne 3) {
            try { Set-FwAuditState $orig } catch { }
            throw 'Windows did not accept the firewall audit change (a policy may control it), so the test was not started.'
        }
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
    'trace-stop' {
        Assert-Admin 'Putting the firewall audit setting back'
        Set-FwAuditState ([int]$A1)
        $now = Get-FwAuditState
        if ($null -ne $now -and $now -ne [int]$A1) { throw 'The firewall audit setting could not be put back to its previous value.' }
        J ([ordered]@{ ok = $true })
    }
    default { throw "Unknown action '$Action'" }
}
} catch {
    J ([ordered]@{ error = "$($_.Exception.Message)" })
    exit 1
}
