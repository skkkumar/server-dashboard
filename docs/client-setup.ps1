# Fleet client setup - connect this computer (e.g. your laptop) to the GPU servers.
# Run in PowerShell (no admin needed unless Tailscale must be installed):
#   irm https://skkkumar.github.io/server-dashboard/client-setup.ps1 | iex
# With options:
#   iex "& { $(irm https://skkkumar.github.io/server-dashboard/client-setup.ps1) } -Token YOURTOKEN -Servers india-pc,finland-pc"
# After it finishes:  fleet status | fleet run auto nvidia-smi | fleet push/pull ...
param(
    [string]$Token    = '',
    [string[]]$Servers = @(),
    [string]$KeyFile  = ''
)
$ErrorActionPreference = 'Stop'
$Base = 'https://skkkumar.github.io/server-dashboard'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
$IsWin = [System.Environment]::OSVersion.Platform -eq 'Win32NT'

Write-Host '==> Tailscale' -ForegroundColor Cyan
$ts = 'tailscale'
if ($IsWin) {
    $tsPath = 'C:\Program Files\Tailscale\tailscale.exe'
    if (-not (Test-Path $tsPath)) {
        Write-Host 'Installing Tailscale (approve the admin prompt if one appears)...'
        winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements
    }
    if (Test-Path $tsPath) { $ts = $tsPath } else { throw 'Tailscale not found. Install it from https://tailscale.com/download and re-run.' }
} elseif (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
    throw 'Install Tailscale first (https://tailscale.com/download), sign in, then re-run this script.'
}
$state = (& $ts status 2>&1) -join ' '
if ($state -match 'Logged out|NeedsLogin|not logged in') {
    Write-Host 'A browser sign-in will open - log in with the fleet Tailscale account.' -ForegroundColor Yellow
    & $ts up
}

Write-Host '==> SSH key' -ForegroundColor Cyan
$sshDir = Join-Path $HOME '.ssh'
if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir -Force | Out-Null }
if (-not $KeyFile) { $KeyFile = Join-Path $sshDir 'id_ed25519_fleet' }
if (-not (Test-Path $KeyFile)) {
    $comment = "$env:USERNAME@$(hostname)-fleet"
    if ($PSVersionTable.PSVersion.Major -ge 6) { ssh-keygen -t ed25519 -f $KeyFile -N '' -C $comment -q }
    else { ssh-keygen -t ed25519 -f $KeyFile -N '""' -C $comment -q }
}
$pub = (Get-Content "$KeyFile.pub" -Raw).Trim()

Write-Host '==> Registering key on the servers' -ForegroundColor Cyan
$all = Invoke-RestMethod -Uri "$Base/servers.json"
if ($Servers.Count) { $all = @($all | Where-Object { $Servers -contains $_.name }) }
if (-not $Token) { $Token = Read-Host 'Fleet token (ask the fleet admin; it lives in C:\ProgramData\ServerDash\token.txt on a server)' }
foreach ($s in $all) {
    try {
        Invoke-RestMethod -Method Post -Uri "https://$($s.dns)/api/keys" -TimeoutSec 25 `
            -Headers @{ 'X-Dash-Token' = $Token } -ContentType 'application/json' `
            -Body (@{ key = $pub } | ConvertTo-Json) | Out-Null
        Write-Host "  $($s.name): key registered"
    } catch {
        $msg = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $msg = $_.ErrorDetails.Message }
        if ($msg -match 'already authorized') { Write-Host "  $($s.name): key was already registered" }
        else { Write-Warning "  $($s.name): FAILED - $($_.Exception.Message) $msg (is this device on the tailnet yet?)" }
    }
}

Write-Host '==> SSH config aliases' -ForegroundColor Cyan
$cfgPath = Join-Path $sshDir 'config'
$cfg = ''
if (Test-Path $cfgPath) { $cfg = Get-Content $cfgPath -Raw }
foreach ($s in $all) {
    if ($cfg -notmatch "(?im)^\s*Host\s+$([regex]::Escape($s.name))\s*$") {
        $block = "`nHost $($s.name)`n  HostName $($s.dns)`n  User $($s.user)`n  IdentityFile $KeyFile`n"
        Add-Content -Path $cfgPath -Value $block
        Write-Host "  added: Host $($s.name) -> $($s.user)@$($s.dns)"
    } else { Write-Host "  kept existing: Host $($s.name)" }
}

Write-Host '==> Installing the fleet CLI' -ForegroundColor Cyan
$fleetDir = Join-Path $HOME '.fleet'
New-Item -ItemType Directory -Path $fleetDir -Force | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "$Base/fleet.ps1" -OutFile (Join-Path $fleetDir 'fleet.ps1')
$profilePath = $PROFILE.CurrentUserAllHosts
if (-not $profilePath) { $profilePath = $PROFILE }
if (-not (Test-Path $profilePath)) { New-Item -ItemType File -Path $profilePath -Force | Out-Null }
$profileText = ''
$pt = Get-Content $profilePath -Raw
if ($pt) { $profileText = [string]$pt }
if ($profileText -notmatch 'function\s+fleet\s') {
    Add-Content -Path $profilePath -Value "`nfunction fleet { & (Join-Path `$HOME '.fleet\fleet.ps1') @args }"
    Write-Host "  'fleet' command added to your PowerShell profile (open a new PowerShell to use it)"
} else { Write-Host "  'fleet' command already in profile" }

Write-Host '==> Connectivity test' -ForegroundColor Cyan
foreach ($s in $all) {
    try {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $who = (ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new $s.name whoami 2>&1) -join ' '
        } else {
            # PS 5.1 turns native stderr into errors under -ErrorAction Stop; let cmd swallow stderr
            $who = cmd /c "ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new $($s.name) whoami 2>nul"
        }
        if ($LASTEXITCODE -eq 0) { Write-Host "  $($s.name): OK ($who)" -ForegroundColor Green }
        else { Write-Warning "  $($s.name): ssh failed ($who)" }
    } catch { Write-Warning "  $($s.name): ssh test error - $($_.Exception.Message)" }
}

Write-Host ''
Write-Host '================ Client setup complete ================' -ForegroundColor Green
Write-Host 'Try (in a NEW PowerShell window):'
Write-Host '  fleet status                          # live load of every server'
Write-Host '  fleet run auto nvidia-smi             # run on the least-busy GPU server'
Write-Host '  fleet run finland-pc whoami           # run on a specific server'
Write-Host '  fleet push india-pc .\scene.zip work/ # copy files there'
Write-Host '  fleet pull india-pc work/out.mp4 .    # copy results back'
