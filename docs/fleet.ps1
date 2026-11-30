# fleet - tiny client CLI for the GPU server fleet.
#   fleet status                         live load of every server
#   fleet run <server|auto> <command..>  run a command over SSH (auto = least-busy GPU)
#   fleet push <server> <local> [remote] copy files/folders to a server (scp -r)
#   fleet pull <server> <remote> [local] copy files/folders back
# Servers come from servers.json (SSH aliases are set up by client-setup.ps1).
$ErrorActionPreference = 'Stop'
$Base = 'https://skkkumar.github.io/server-dashboard'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

$cacheFile = Join-Path $HOME '.fleet\servers.json'
function Get-Servers {
    try {
        $s = Invoke-RestMethod -Uri "$Base/servers.json" -TimeoutSec 10
        try { $s | ConvertTo-Json | Set-Content $cacheFile -Encoding UTF8 } catch {}
        return @($s)
    } catch {
        if (Test-Path $cacheFile) { return @(Get-Content $cacheFile -Raw | ConvertFrom-Json) }
        throw "Cannot load the server list ($($_.Exception.Message)) and no cached copy exists."
    }
}

function Get-ServerStatus($server) {
    try { return Invoke-RestMethod -Uri "https://$($server.dns)/api/status" -TimeoutSec 10 } catch { return $null }
}

function Show-Status {
    $rows = foreach ($s in (Get-Servers)) {
        $st = Get-ServerStatus $s
        if ($st) {
            $gpu = if ($st.gpus -and $st.gpus.Count) { $st.gpus[0] } else { $null }
            [pscustomobject]@{
                server = $s.name
                state  = 'online'
                cpu    = "$($st.cpuPct)%"
                ram    = "{0:N1}/{1:N1} GB" -f (($st.memTotalMB - $st.memFreeMB)/1024), ($st.memTotalMB/1024)
                gpu    = if ($gpu) { "$($gpu.utilPct)%" } else { '-' }
                vram   = if ($gpu) { "{0:N1}/{1:N1} GB" -f ($gpu.memUsedMB/1024), ($gpu.memTotalMB/1024) } else { '-' }
                temp   = if ($gpu) { "$($gpu.tempC)C" } else { '-' }
                uptime = "{0:N1} h" -f ($st.uptimeSec/3600)
            }
        } else {
            [pscustomobject]@{ server = $s.name; state = 'OFFLINE'; cpu='-'; ram='-'; gpu='-'; vram='-'; temp='-'; uptime='-' }
        }
    }
    $rows | Format-Table -AutoSize
}

function Resolve-Target([string]$name) {
    $servers = Get-Servers
    if ($name -eq 'auto') {
        $best = $null; $bestScore = [double]::MaxValue
        foreach ($s in $servers) {
            $st = Get-ServerStatus $s
            if (-not $st) { continue }
            $gpuUtil = 101; $vramPct = 101
            if ($st.gpus -and $st.gpus.Count) {
                $gpuUtil = $st.gpus[0].utilPct
                $vramPct = 100.0 * $st.gpus[0].memUsedMB / [Math]::Max(1, $st.gpus[0].memTotalMB)
            }
            $score = $gpuUtil * 2 + $vramPct + $st.cpuPct * 0.5
            if ($score -lt $bestScore) { $bestScore = $score; $best = $s }
        }
        if (-not $best) { throw 'No server is reachable right now.' }
        Write-Host "[fleet] auto -> $($best.name)" -ForegroundColor Cyan
        return $best
    }
    $hit = $servers | Where-Object { $_.name -eq $name }
    if (-not $hit) { throw "Unknown server '$name'. Known: $(($servers | ForEach-Object name) -join ', ')" }
    return $hit
}

$cmd = if ($args.Count) { [string]$args[0] } else { 'help' }
switch ($cmd) {
    'status' { Show-Status }
    'usage' {
        if ($args.Count -lt 2) { throw 'Usage: fleet usage <server> [hourly|daily|weekly|monthly]' }
        $s = Resolve-Target ([string]$args[1])
        $period = if ($args.Count -ge 3) { [string]$args[2] } else { 'daily' }
        $h = Invoke-RestMethod -Uri "https://$($s.dns)/api/history?period=$period" -TimeoutSec 15
        @($h.buckets) | ForEach-Object {
            [pscustomobject]@{
                bucket    = $_.t
                busyHours = [math]::Round($_.busyMin / 60, 1)
                recordedH = $_.hoursRecorded
                avgGpu    = $_.avgGpu
                maxGpu    = $_.maxGpu
                avgCpu    = $_.avgCpu
            }
        } | Format-Table -AutoSize
        Write-Host "busy = GPU >= $($h.busyRule.gpuPct)% or CPU >= $($h.busyRule.cpuPct)%"
    }
    'run' {
        if ($args.Count -lt 3) { throw 'Usage: fleet run <server|auto> <command...>' }
        $s = Resolve-Target ([string]$args[1])
        $remote = ($args[2..($args.Count-1)] | ForEach-Object { [string]$_ }) -join ' '
        ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new $s.name $remote
        if ($LASTEXITCODE -eq 255) { Write-Warning "SSH could not authenticate. Run client-setup.ps1 on this machine first (it registers this computer's key on the servers)." }
        exit $LASTEXITCODE
    }
    'push' {
        if ($args.Count -lt 3) { throw 'Usage: fleet push <server> <localPath> [remotePath]' }
        $s = Resolve-Target ([string]$args[1])
        $remotePath = if ($args.Count -ge 4) { [string]$args[3] } else { '.' }
        scp -r -o BatchMode=yes -o ConnectTimeout=15 ([string]$args[2]) ("$($s.name):$remotePath")
        exit $LASTEXITCODE
    }
    'pull' {
        if ($args.Count -lt 3) { throw 'Usage: fleet pull <server> <remotePath> [localPath]' }
        $s = Resolve-Target ([string]$args[1])
        $localPath = if ($args.Count -ge 4) { [string]$args[3] } else { '.' }
        scp -r -o BatchMode=yes -o ConnectTimeout=15 ("$($s.name):$([string]$args[2])") $localPath
        exit $LASTEXITCODE
    }
    default {
        Write-Host 'fleet - GPU server fleet CLI'
        Write-Host '  fleet status'
        Write-Host '  fleet usage <server> [hourly|daily|weekly|monthly]'
        Write-Host '  fleet run <server|auto> <command...>'
        Write-Host '  fleet push <server> <localPath> [remotePath]'
        Write-Host '  fleet pull <server> <remotePath> [localPath]'
        Write-Host "  servers: $(((Get-Servers) | ForEach-Object name) -join ', ')"
    }
}
