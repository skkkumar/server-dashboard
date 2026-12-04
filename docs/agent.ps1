# ServerDash agent - tiny status + SSH-access + utilization-history API served on
# localhost, exposed to the tailnet via `tailscale serve` (TLS, tailnet-only).
# Runs as SYSTEM from a scheduled task. Windows PowerShell 5.1 compatible.
$ErrorActionPreference = 'Continue'

$BaseDir    = 'C:\ProgramData\ServerDash'
$ConfigPath = Join-Path $BaseDir 'config.json'
$TokenPath  = Join-Path $BaseDir 'token.txt'
$LogPath    = Join-Path $BaseDir 'agent.log'
$AgentVersion = '1.3.0'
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
$config = @{ port = 8484; allowedOrigins = @(); keysPath = 'C:\ProgramData\ssh\administrators_authorized_keys'; busyGpuPct = 30; busyCpuPct = 50 }
if (Test-Path $ConfigPath) {
    $j = Get-Content $ConfigPath -Raw | ConvertFrom-Json
    if ($j.port)           { $config.port = [int]$j.port }
    if ($j.allowedOrigins) { $config.allowedOrigins = @($j.allowedOrigins) }
    if ($j.keysPath)       { $config.keysPath = [string]$j.keysPath }
    if ($j.busyGpuPct)     { $config.busyGpuPct = [int]$j.busyGpuPct }
    if ($j.busyCpuPct)     { $config.busyCpuPct = [int]$j.busyCpuPct }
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

# ---- fleet queue / builds / mail (MASTER_PLAN section 3 folder map) ----
$WorkRoot = [Environment]::GetEnvironmentVariable('WORK_ROOT', 'Machine')
if (-not $WorkRoot) { $WorkRoot = 'D:\' }
$MachineName = $env:COMPUTERNAME
try {
    $mj = Get-Content (Join-Path $WorkRoot 'ops\machine.json') -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($mj.name) { $MachineName = [string]$mj.name }
} catch {}

function Get-JobSummary([System.IO.FileInfo]$f) {
    $o = @{ file = $f.Name; mtime = $f.LastWriteTime.ToUniversalTime().ToString('o') }
    try {
        $j = Get-Content $f.FullName -Raw | ConvertFrom-Json
        foreach ($k in @('id', 'project', 'type', 'priority', 'gpu_gb', 'created', 'attempts', 'from')) {
            if ($null -ne $j.$k) { $o[$k] = $j.$k }
        }
    } catch {}
    return $o
}

function Get-QueueObject {
    $qdir = Join-Path $WorkRoot 'queue'
    $out = @{
        host   = $MachineName
        time   = (Get-Date).ToUniversalTime().ToString('o')
        paused = (Test-Path (Join-Path $qdir 'paused.flag'))
    }
    foreach ($state in @('pending', 'running')) {
        $jobs = @()
        $dir = Join-Path $qdir $state
        if (Test-Path $dir) {
            foreach ($f in @(Get-ChildItem $dir -Filter *.json -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
                $jobs += Get-JobSummary $f
            }
        }
        $out[$state] = $jobs
    }
    foreach ($state in @('done', 'failed')) {
        $cnt = 0; $recent = @()
        $dir = Join-Path $qdir $state
        if (Test-Path $dir) {
            $files = @(Get-ChildItem $dir -Filter *.json -File -ErrorAction SilentlyContinue | Sort-Object Name)
            $cnt = $files.Count
            foreach ($f in @($files | Select-Object -Last 3)) { $recent += Get-JobSummary $f }
        }
        $out[$state + 'Count'] = $cnt
        $out[$state + 'Recent'] = $recent
    }
    $builds = @()
    $bdir = Join-Path $WorkRoot 'builds'
    if (Test-Path $bdir) {
        foreach ($d in @(Get-ChildItem $bdir -Directory -ErrorAction SilentlyContinue)) {
            $apk = Join-Path $d.FullName 'latest.apk'
            if (Test-Path $apk) {
                $fi = Get-Item $apk
                $builds += @{ project = $d.Name; sizeMB = [math]::Round($fi.Length / 1MB, 1); builtAt = $fi.LastWriteTime.ToUniversalTime().ToString('o') }
            }
        }
    }
    $out['builds'] = $builds
    $mail = @{}
    foreach ($mb in @('to-india', 'to-finland', 'to-chat')) {
        $d = Join-Path $WorkRoot ('mail\' + $mb)
        $mail[$mb] = if (Test-Path $d) { @(Get-ChildItem $d -Filter *.md -File -ErrorAction SilentlyContinue).Count } else { 0 }
    }
    $out['mail'] = $mail
    return $out
}

function New-QueueJob($body) {
    if (-not $body) { return @{ ok = $false; error = 'Body must be JSON.' } }
    foreach ($k in @('project', 'command')) {
        if (-not $body.$k) { return @{ ok = $false; error = "Missing field: $k" } }
    }
    $proj = "$($body.project)" -replace '[^A-Za-z0-9\-]', ''
    if (-not $proj) { return @{ ok = $false; error = 'Bad project name.' } }
    $type = "$($body.type)" -replace '[^A-Za-z0-9\-]', ''
    if (@('generate', 'train', 'render', 'build', 'other') -notcontains $type) { $type = 'other' }
    $priority = "$($body.priority)".ToLower()
    if (@('urgent', 'normal', 'backlog') -notcontains $priority) { $priority = 'normal' }
    $gpu = 0
    try { $gpu = [int]$body.gpu_gb } catch {}
    $pend = Join-Path $WorkRoot 'queue\pending'
    if (-not (Test-Path $pend)) { return @{ ok = $false; error = "No queue on this machine ($pend missing)." } }
    $assetsDirName = if ($MachineName -eq 'finland-pc') { 'assets' } else { 'assets-local' }
    $stamp = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ('{0:x4}' -f (Get-Random -Maximum 65536))
    $job = @{
        id       = ('{0}-{1}-{2}' -f $stamp, $proj, $type)
        project  = $proj
        type     = $type
        command  = [string]$body.command
        folder   = if ($body.folder) { [string]$body.folder } else { Join-Path $WorkRoot ('Projects\' + $proj) }
        gpu_gb   = $gpu
        priority = $priority
        output   = if ($body.output) { [string]$body.output } else { Join-Path $WorkRoot ($assetsDirName + '\' + $proj) }
        created  = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        from     = 'dashboard@' + $MachineName
        attempts = 0
    }
    $name = '{0}_{1}_{2}_{3}.json' -f $stamp, $priority, $proj, $type
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $pend $name), ($job | ConvertTo-Json), $enc)
    Write-DashLog ("job submitted via API: " + $name)
    return @{ ok = $true; file = $name; id = $job.id }
}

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

# ---- utilization history (1-min samples -> hourly rollups on disk) ----
$HistDir = Join-Path $BaseDir 'history'
if (-not (Test-Path $HistDir)) { New-Item -ItemType Directory -Path $HistDir -Force | Out-Null }
$HourlyCsv = Join-Path $HistDir 'hourly.csv'
$script:minBuf = New-Object System.Collections.ArrayList
$script:bufHourKey = $null
$script:lastSampleAt = [datetime]::MinValue
$script:lastPruneDay = ''

function Get-QuickSample {
    $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    $os = Get-CimInstance Win32_OperatingSystem
    $memPct = [int](100 - 100.0 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)
    $gpu = $null; $vramPct = $null
    if ($NvSmi) {
        $out = @(& $NvSmi --query-gpu=utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>$null) | Select-Object -First 1
        if ($out) {
            $p = "$out" -split ',\s*'
            if ($p.Count -ge 3) { $gpu = [int]$p[0]; $vramPct = [int](100.0 * [double]$p[1] / [Math]::Max(1, [double]$p[2])) }
        }
    }
    return [pscustomobject]@{ cpu = [int]$cpu; gpu = $gpu; memPct = $memPct; vramPct = $vramPct }
}

function Save-HourRollup {
    if ($script:minBuf.Count -eq 0 -or -not $script:bufHourKey) { return }
    $cpuAvg = [math]::Round(($script:minBuf | Measure-Object -Property cpu -Average).Average, 1)
    $gpuVals = @($script:minBuf | Where-Object { $null -ne $_.gpu })
    $gpuAvg = ''
    $gpuMax = ''
    if ($gpuVals.Count) {
        $gpuAvg = [math]::Round(($gpuVals | Measure-Object -Property gpu -Average).Average, 1)
        $gpuMax = ($gpuVals | Measure-Object -Property gpu -Maximum).Maximum
    }
    $busy = @($script:minBuf | Where-Object { ($null -ne $_.gpu -and $_.gpu -ge $config.busyGpuPct) -or ($_.cpu -ge $config.busyCpuPct) }).Count
    Add-Content -Path $HourlyCsv -Value ("{0},{1},{2},{3},{4},{5}" -f $script:bufHourKey, $cpuAvg, $gpuAvg, $gpuMax, $busy, $script:minBuf.Count)
    $script:minBuf.Clear()
}

function Invoke-SampleTick {
    $now = Get-Date
    if (($now - $script:lastSampleAt).TotalSeconds -lt 55) { return }
    $script:lastSampleAt = $now
    try {
        $hourKey = $now.ToString('yyyy-MM-ddTHH:00')
        if ($script:bufHourKey -and $hourKey -ne $script:bufHourKey) { Save-HourRollup }
        $script:bufHourKey = $hourKey
        $s = Get-QuickSample
        [void]$script:minBuf.Add($s)
        $day = $now.ToString('yyyy-MM-dd')
        $epoch = [int][double]((Get-Date).ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds
        Add-Content -Path (Join-Path $HistDir "raw-$day.csv") -Value ("{0},{1},{2},{3},{4}" -f $epoch, $s.cpu, $(if ($null -ne $s.gpu) { $s.gpu } else { '' }), $s.memPct, $(if ($null -ne $s.vramPct) { $s.vramPct } else { '' }))
        if ($script:lastPruneDay -ne $day) {
            $script:lastPruneDay = $day
            Get-ChildItem $HistDir -Filter 'raw-*.csv' -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    } catch { Write-DashLog ("sample error: " + $_.Exception.Message) }
}

function Read-HourRecords {
    $recs = New-Object System.Collections.ArrayList
    if (Test-Path $HourlyCsv) {
        foreach ($line in [System.IO.File]::ReadAllLines($HourlyCsv)) {
            $p = $line -split ','
            if ($p.Count -ge 6) {
                [void]$recs.Add([pscustomobject]@{
                    hour = $p[0]
                    cpu = [double]$p[1]
                    gpu = $(if ($p[2] -ne '') { [double]$p[2] } else { $null })
                    gpuMax = $(if ($p[3] -ne '') { [double]$p[3] } else { $null })
                    busyMin = [int]$p[4]
                    samples = [int]$p[5]
                })
            }
        }
    }
    if ($script:minBuf.Count -and $script:bufHourKey) {
        $gpuVals = @($script:minBuf | Where-Object { $null -ne $_.gpu })
        [void]$recs.Add([pscustomobject]@{
            hour = $script:bufHourKey
            cpu = [math]::Round(($script:minBuf | Measure-Object -Property cpu -Average).Average, 1)
            gpu = $(if ($gpuVals.Count) { [math]::Round(($gpuVals | Measure-Object -Property gpu -Average).Average, 1) } else { $null })
            gpuMax = $(if ($gpuVals.Count) { ($gpuVals | Measure-Object -Property gpu -Maximum).Maximum } else { $null })
            busyMin = @($script:minBuf | Where-Object { ($null -ne $_.gpu -and $_.gpu -ge $config.busyGpuPct) -or ($_.cpu -ge $config.busyCpuPct) }).Count
            samples = $script:minBuf.Count
        })
    }
    return ,$recs
}

function Get-IsoWeekKey([datetime]$d) {
    $thursday = $d.AddDays(3 - ((([int]$d.DayOfWeek) + 6) % 7))
    $cal = [System.Globalization.CultureInfo]::InvariantCulture.Calendar
    $week = $cal.GetWeekOfYear($thursday, [System.Globalization.CalendarWeekRule]::FirstFourDayWeek, [DayOfWeek]::Monday)
    return ('{0}-W{1:d2}' -f $thursday.Year, $week)
}

function Get-History([string]$period) {
    $recs = Read-HourRecords
    $limit = 30
    $keyFn = { param($r, $d) $r.hour.Substring(0, 10) }
    switch ($period) {
        'hourly'  { $limit = 48; $keyFn = { param($r, $d) $r.hour } }
        'daily'   { $limit = 30; $keyFn = { param($r, $d) $r.hour.Substring(0, 10) } }
        'weekly'  { $limit = 26; $keyFn = { param($r, $d) Get-IsoWeekKey $d } }
        'monthly' { $limit = 12; $keyFn = { param($r, $d) $r.hour.Substring(0, 7) } }
    }
    $groups = [ordered]@{}
    foreach ($r in $recs) {
        $d = [datetime]::ParseExact($r.hour, 'yyyy-MM-ddTHH:00', $null)
        $k = & $keyFn $r $d
        if (-not $groups.Contains($k)) {
            $groups[$k] = @{ busyMin = 0; samples = 0; cpuW = 0.0; gpuW = 0.0; gpuSamples = 0; gpuMax = $null; hours = 0 }
        }
        $g = $groups[$k]
        $g.busyMin += $r.busyMin
        $g.samples += $r.samples
        $g.hours += 1
        $g.cpuW += $r.cpu * $r.samples
        if ($null -ne $r.gpu) {
            $g.gpuW += $r.gpu * $r.samples
            $g.gpuSamples += $r.samples
            if ($null -eq $g.gpuMax -or $r.gpuMax -gt $g.gpuMax) { $g.gpuMax = $r.gpuMax }
        }
    }
    $keys = @($groups.Keys)
    if ($keys.Count -gt $limit) { $keys = $keys[($keys.Count - $limit)..($keys.Count - 1)] }
    $buckets = @()
    foreach ($k in $keys) {
        $g = $groups[$k]
        $buckets += @{
            t = $k
            busyMin = $g.busyMin
            hoursRecorded = $g.hours
            avgCpu = $(if ($g.samples) { [math]::Round($g.cpuW / $g.samples, 1) } else { $null })
            avgGpu = $(if ($g.gpuSamples) { [math]::Round($g.gpuW / $g.gpuSamples, 1) } else { $null })
            maxGpu = $g.gpuMax
        }
    }
    return @{
        period = $period
        busyRule = @{ gpuPct = $config.busyGpuPct; cpuPct = $config.busyCpuPct }
        buckets = $buckets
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

function Invoke-HandleRequest($ctx) {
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
        return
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
            return
        }
    }

    switch -Regex ("$($req.HttpMethod) $path") {
        '^GET /api/ping$'   { Send-Json $ctx 200 @{ ok = $true } }
        '^GET /api/status$' { Send-Json $ctx 200 (Get-StatusObject) }
        '^GET /api/history$' {
            $period = "$($req.QueryString['period'])".ToLower()
            if (@('hourly','daily','weekly','monthly') -notcontains $period) { $period = 'daily' }
            Send-Json $ctx 200 (Get-History $period)
        }
        '^GET /api/queue$'  { Send-Json $ctx 200 (Get-QueueObject) }
        '^POST /api/submit$' {
            $r = New-QueueJob $body
            if ($r.ok) { Send-Json $ctx 200 $r } else { Send-Json $ctx 400 $r }
        }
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
        '^GET /fleet3d\.html$' {
            $ui = Get-UiFile 'fleet3d.html' 'text/html; charset=utf-8'
            if ($ui) {
                $res.ContentType = $ui.contentType
                $res.OutputStream.Write($ui.bytes, 0, $ui.bytes.Length)
                $res.Close()
            } else { Send-Json $ctx 502 @{ error = 'fleet3d.html unavailable' } }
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
}

Invoke-SampleTick
$script:pending = $listener.BeginGetContext($null, $null)
while ($listener.IsListening) {
    try {
        Invoke-SampleTick
        if ($script:pending.AsyncWaitHandle.WaitOne(1000)) {
            $ctx = $listener.EndGetContext($script:pending)
            $script:pending = $listener.BeginGetContext($null, $null)
            try { Invoke-HandleRequest $ctx } catch {
                Write-DashLog ("request error: " + $_.Exception.Message)
                try { $ctx.Response.Close() } catch {}
            }
        }
    } catch {
        Write-DashLog ("loop error: " + $_.Exception.Message)
        try { $script:pending = $listener.BeginGetContext($null, $null) } catch {}
        Start-Sleep -Seconds 1
    }
}
