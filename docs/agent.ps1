# ServerDash agent - tiny status + SSH-access API served on localhost,
# exposed to the tailnet via `tailscale serve` (TLS, tailnet-only).
# Runs as SYSTEM from a scheduled task. Windows PowerShell 5.1 compatible.
$ErrorActionPreference = 'Continue'

$BaseDir    = 'C:\ProgramData\ServerDash'
$ConfigPath = Join-Path $BaseDir 'config.json'
$TokenPath  = Join-Path $BaseDir 'token.txt'
$LogPath    = Join-Path $BaseDir 'agent.log'
$AgentVersion = '1.1.0'
$PagesBase  = 'https://skkkumar.github.io/server-dashboard'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

function Write-DashLog([string]$msg) {
    try {
        if ((Test-Path $LogPath) -and ((Get-Item $LogPath).Length -gt 1MB)) {
            Move-Item -Force $LogPath ($LogPath + '.old')
        }
        Add-Content -Path $LogPath -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg)
    } catch {}
}

# ---- config ----
$config = @{ port = 8484; allowedOrigins = @(); keysPath = 'C:\ProgramData\ssh\administrators_authorized_keys' }
if (Test-Path $ConfigPath) {
    $j = Get-Content $ConfigPath -Raw | ConvertFrom-Json
    if ($j.port)           { $config.port = [int]$j.port }
    if ($j.allowedOrigins) { $config.allowedOrigins = @($j.allowedOrigins) }
    if ($j.keysPath)       { $config.keysPath = [string]$j.keysPath }
}
$token = ''
if (Test-Path $TokenPath) { $token = (Get-Content $TokenPath -Raw).Trim() }

# Any HTTPS origin on this tailnet is also allowed (the UI can be served from a peer)
$tailnetOriginRegex = $null
try {
    $ts = & 'C:\Program Files\Tailscale\tailscale.exe' status --json 2>$null | ConvertFrom-Json
    if ($ts.MagicDNSSuffix) {
        $tailnetOriginRegex = '^https://[a-z0-9-]+\.' + [regex]::Escape($ts.MagicDNSSuffix.Trim('.')) + '$'
    }
} catch {}

function Test-AllowedOrigin([string]$origin) {
    if (-not $origin) { return $false }
    if ($config.allowedOrigins -contains $origin) { return $true }
    if ($tailnetOriginRegex -and $origin -match $tailnetOriginRegex) { return $true }
    return $false
}

# Small cache for proxied UI files from GitHub Pages
$script:uiCache = @{}
function Get-UiFile([string]$name, [string]$contentType) {
    $now = Get-Date
    $hit = $script:uiCache[$name]
    if ($hit -and ($now - $hit.at).TotalSeconds -lt 300) { return $hit }
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Uri "$PagesBase/$name" -TimeoutSec 20
        $entry = @{ at = $now; bytes = $r.Content; contentType = $contentType }
        if ($entry.bytes -is [string]) { $entry.bytes = [System.Text.Encoding]::UTF8.GetBytes($entry.bytes) }
        $script:uiCache[$name] = $entry
        return $entry
    } catch {
        if ($hit) { return $hit }
        return $null
    }
}

$KeyLineRegex = '^(?<type>(ssh|ecdsa|sk)-[A-Za-z0-9@._\-]+)\s+(?<blob>[A-Za-z0-9+/=]+)(\s+(?<comment>\S.*))?$'

function Get-KeyFingerprint([string]$blob) {
    try {
        $bytes = [Convert]::FromBase64String($blob)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hash = $sha.ComputeHash($bytes)
        return 'SHA256:' + [Convert]::ToBase64String($hash).TrimEnd('=')
    } catch { return 'invalid' }
}

function Read-AuthorizedKeys {
    $entries = @()
    if (-not (Test-Path $config.keysPath)) { return ,$entries }
    $lines = [System.IO.File]::ReadAllLines($config.keysPath)
    foreach ($line in $lines) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        $m = [regex]::Match($t, $KeyLineRegex)
        if ($m.Success) {
            $entries += @{
                type        = $m.Groups['type'].Value
                comment     = $m.Groups['comment'].Value
                fingerprint = Get-KeyFingerprint $m.Groups['blob'].Value
            }
        } else {
            $entries += @{ type = 'unparsed'; comment = $t.Substring(0, [Math]::Min(40, $t.Length)); fingerprint = 'unparsed' }
        }
    }
    return ,$entries
}

function Add-AuthorizedKey([string]$keyLine) {
    $t = $keyLine.Trim()
    $m = [regex]::Match($t, $KeyLineRegex)
    if (-not $m.Success) { return @{ ok = $false; error = 'Key does not look like an OpenSSH public key line.' } }
    $newBlob = $m.Groups['blob'].Value
    $fp = Get-KeyFingerprint $newBlob
    if ($fp -eq 'invalid') { return @{ ok = $false; error = 'Key material is not valid base64.' } }
    $existing = ''
    if (Test-Path $config.keysPath) { $existing = [System.IO.File]::ReadAllText($config.keysPath) }
    foreach ($line in ($existing -split "`r?`n")) {
        $em = [regex]::Match($line.Trim(), $KeyLineRegex)
        if ($em.Success -and $em.Groups['blob'].Value -eq $newBlob) {
            return @{ ok = $false; error = 'This key is already authorized.' }
        }
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { $existing += "`n" }
    [System.IO.File]::WriteAllText($config.keysPath, $existing + $t + "`n", $enc)
    Write-DashLog ("key ADDED {0} ({1})" -f $fp, $m.Groups['comment'].Value)
    return @{ ok = $true; fingerprint = $fp }
}

function Remove-AuthorizedKey([string]$fingerprint) {
    if (-not (Test-Path $config.keysPath)) { return @{ ok = $false; error = 'No authorized keys file.' } }
    $lines = [System.IO.File]::ReadAllLines($config.keysPath)
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = 0
    foreach ($line in $lines) {
        $m = [regex]::Match($line.Trim(), $KeyLineRegex)
        if ($m.Success -and (Get-KeyFingerprint $m.Groups['blob'].Value) -eq $fingerprint) { $removed++; continue }
        $kept.Add($line)
    }
    if ($removed -eq 0) { return @{ ok = $false; error = 'No key with that fingerprint.' } }
    $enc = New-Object System.Text.UTF8Encoding($false)
    $text = ($kept -join "`n").TrimEnd("`n")
    if ($text.Length -gt 0) { $text += "`n" }
    [System.IO.File]::WriteAllText($config.keysPath, $text, $enc)
    Write-DashLog ("key REMOVED {0}" -f $fingerprint)
    return @{ ok = $true; removed = $removed }
}

function Get-NvidiaSmiPath {
    $c = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    foreach ($p in @("$env:SystemRoot\System32\nvidia-smi.exe", 'C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe')) {
        if (Test-Path $p) { return $p }
    }
    return $null
}
$NvSmi = Get-NvidiaSmiPath

function Get-StatusObject {
    $os = Get-CimInstance Win32_OperatingSystem
    $uptime = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    $disks = @()
    foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
        if ($d.Size -gt 0) {
            $disks += @{ letter = $d.DeviceID; label = "$($d.VolumeName)"; totalGB = [math]::Round($d.Size / 1GB, 1); freeGB = [math]::Round($d.FreeSpace / 1GB, 1) }
        }
    }
    $sshd = Get-Service sshd -ErrorAction SilentlyContinue
    $gpus = @()
    if ($NvSmi) {
        $out = & $NvSmi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits 2>$null
        foreach ($line in @($out)) {
            $parts = "$line" -split ',\s*'
            if ($parts.Count -ge 5) {
                $gpus += @{ name = $parts[0]; utilPct = [int]$parts[1]; memUsedMB = [int]$parts[2]; memTotalMB = [int]$parts[3]; tempC = [int]$parts[4] }
            }
        }
    }
    return @{
        host         = $env:COMPUTERNAME
        os           = $os.Caption.Trim()
        uptimeSec    = $uptime
        cpuPct       = if ($null -ne $cpu) { [int]$cpu } else { $null }
        memTotalMB   = [int]($os.TotalVisibleMemorySize / 1024)
        memFreeMB    = [int]($os.FreePhysicalMemory / 1024)
        disks        = $disks
        gpus         = $gpus
        sshd         = if ($sshd) { "$($sshd.Status)" } else { 'absent' }
        agentVersion = $AgentVersion
        time         = (Get-Date).ToUniversalTime().ToString('o')
    }
}

# ---- HTTP server ----
$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:$($config.port)/"
$listener.Prefixes.Add($prefix)
$listener.Start()
Write-DashLog "agent $AgentVersion listening on $prefix"

function Send-Json($ctx, [int]$code, $obj) {
    $json = $obj | ConvertTo-Json -Depth 6 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $ctx.Response.StatusCode = $code
    $ctx.Response.ContentType = 'application/json; charset=utf-8'
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}

while ($listener.IsListening) {
    try {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $res = $ctx.Response

        $origin = $req.Headers['Origin']
        if (Test-AllowedOrigin $origin) {
            $res.Headers.Add('Access-Control-Allow-Origin', $origin)
            $res.Headers.Add('Vary', 'Origin')
        }

        if ($req.HttpMethod -eq 'OPTIONS') {
            $res.Headers.Add('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS')
            $res.Headers.Add('Access-Control-Allow-Headers', 'Content-Type, X-Dash-Token')
            $res.Headers.Add('Access-Control-Max-Age', '86400')
            # Chrome Private Network Access: public page -> 100.x address needs this
            if ($req.Headers['Access-Control-Request-Private-Network'] -eq 'true') {
                $res.Headers.Add('Access-Control-Allow-Private-Network', 'true')
            }
            $res.StatusCode = 204
            $res.Close()
            continue
        }

        $path = $req.Url.AbsolutePath
        $body = $null
        if ($req.HasEntityBody) {
            $reader = New-Object System.IO.StreamReader($req.InputStream, $req.ContentEncoding)
            $raw = $reader.ReadToEnd()
            if ($raw) { try { $body = $raw | ConvertFrom-Json } catch {} }
        }

        $needsAuth = ($req.HttpMethod -eq 'POST' -or $req.HttpMethod -eq 'DELETE')
        if ($needsAuth) {
            $given = $req.Headers['X-Dash-Token']
            if (-not $token -or $given -ne $token) {
                Send-Json $ctx 401 @{ error = 'Missing or wrong X-Dash-Token.' }
                continue
            }
        }

        switch -Regex ("$($req.HttpMethod) $path") {
            '^GET /api/ping$'   { Send-Json $ctx 200 @{ ok = $true } }
            '^GET /api/status$' { Send-Json $ctx 200 (Get-StatusObject) }
            '^GET /api/keys$'   { Send-Json $ctx 200 @{ keys = (Read-AuthorizedKeys) } }
            '^POST /api/keys$'  {
                if (-not $body -or -not $body.key) { Send-Json $ctx 400 @{ error = 'Body must be JSON: {"key":"ssh-ed25519 AAAA... comment"}' } }
                else {
                    $r = Add-AuthorizedKey ([string]$body.key)
                    if ($r.ok) { Send-Json $ctx 200 $r } else { Send-Json $ctx 400 $r }
                }
            }
            '^DELETE /api/keys$' {
                if (-not $body -or -not $body.fingerprint) { Send-Json $ctx 400 @{ error = 'Body must be JSON: {"fingerprint":"SHA256:..."}' } }
                else {
                    $r = Remove-AuthorizedKey ([string]$body.fingerprint)
                    if ($r.ok) { Send-Json $ctx 200 $r } else { Send-Json $ctx 400 $r }
                }
            }
            '^GET /(index\.html)?$' {
                $ui = Get-UiFile 'index.html' 'text/html; charset=utf-8'
                if ($ui) {
                    $res.ContentType = $ui.contentType
                    $res.OutputStream.Write($ui.bytes, 0, $ui.bytes.Length)
                    $res.Close()
                } else {
                    $msg = [System.Text.Encoding]::UTF8.GetBytes("ServerDash agent $AgentVersion on $env:COMPUTERNAME (dashboard UI unavailable: no internet access to $PagesBase)")
                    $res.ContentType = 'text/plain; charset=utf-8'
                    $res.OutputStream.Write($msg, 0, $msg.Length)
                    $res.Close()
                }
            }
            '^GET /servers\.json$' {
                $ui = Get-UiFile 'servers.json' 'application/json; charset=utf-8'
                if ($ui) {
                    $res.ContentType = $ui.contentType
                    $res.OutputStream.Write($ui.bytes, 0, $ui.bytes.Length)
                    $res.Close()
                } else { Send-Json $ctx 502 @{ error = 'servers.json unavailable' } }
            }
            default { Send-Json $ctx 404 @{ error = 'Not found.' } }
        }
    } catch {
        Write-DashLog ("request error: " + $_.Exception.Message)
        try { $ctx.Response.Close() } catch {}
    }
}
