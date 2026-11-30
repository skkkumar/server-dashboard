# ServerDash one-command setup for a new Windows server.
# Run from an ADMIN PowerShell:
#   irm https://skkkumar.github.io/server-dashboard/setup.ps1 | iex
# With options (Tailscale pre-auth key for unattended join, shared dashboard token):
#   iex "& { $(irm https://skkkumar.github.io/server-dashboard/setup.ps1) } -AuthKey tskey-auth-XXXX -DashToken YOURTOKEN"
param(
    [string]$AuthKey   = '',
    [string]$DashToken = '',
    [int]$Port         = 8484,
    [string]$Origin    = 'https://skkkumar.github.io',
    [string]$PublicKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKE8Wi8KOVofyRKp+tjXAI24pvfKTkQ6MSrtH+QHIP8E devan@devangini-remote'
)
$ErrorActionPreference = 'Stop'
$Base = 'https://skkkumar.github.io/server-dashboard'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'This script needs an elevated PowerShell. Open PowerShell as Administrator and run:' -ForegroundColor Yellow
    Write-Host "  irm $Base/setup.ps1 | iex"
    exit 1
}

function Step([string]$name, [scriptblock]$block) {
    Write-Host "==> $name" -ForegroundColor Cyan
    & $block
}

Step 'OpenSSH Server' {
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    if ($cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null }
    Set-Service sshd -StartupType Automatic
    Start-Service sshd
}

Step 'Firewall: allow TCP 22 on all profiles' {
    $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($rule) { Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Enabled True -Profile Any }
    else { New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH SSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -Profile Any | Out-Null }
}

Step 'Authorize fleet SSH key' {
    if (-not (Test-Path 'C:\ProgramData\ssh')) { New-Item -ItemType Directory -Path 'C:\ProgramData\ssh' -Force | Out-Null }
    $keyFile = 'C:\ProgramData\ssh\administrators_authorized_keys'
    $enc = New-Object System.Text.UTF8Encoding($false)
    $existing = ''
    if (Test-Path $keyFile) { $existing = [System.IO.File]::ReadAllText($keyFile) }
    if ($existing -notmatch [regex]::Escape(($PublicKey -split '\s+')[1])) {
        if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { $existing += "`n" }
        [System.IO.File]::WriteAllText($keyFile, $existing + $PublicKey + "`n", $enc)
    }
    icacls $keyFile /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
}

Step 'Disable Fast Startup' {
    New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -Value 0 -PropertyType DWord -Force | Out-Null
}

Step 'Tailscale' {
    $ts = 'C:\Program Files\Tailscale\tailscale.exe'
    if (-not (Test-Path $ts)) {
        winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements
        if (-not (Test-Path $ts)) { throw 'Tailscale install failed; install it manually from https://tailscale.com/download then re-run.' }
    }
    $state = (& $ts status 2>&1) -join ' '
    if ($state -match 'Logged out|NeedsLogin|not logged in') {
        if ($AuthKey) { & $ts up --authkey $AuthKey }
        else {
            Write-Host 'A browser sign-in is needed. Complete the login that opens, then the script continues.' -ForegroundColor Yellow
            & $ts up
        }
    }
}

Step 'ServerDash agent' {
    $dir = 'C:\ProgramData\ServerDash'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/agent.ps1" -OutFile (Join-Path $dir 'agent.ps1')
    $cfg = @{ port = $Port; allowedOrigins = @($Origin); keysPath = 'C:\ProgramData\ssh\administrators_authorized_keys' }
    [System.IO.File]::WriteAllText((Join-Path $dir 'config.json'), ($cfg | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
    if (-not $DashToken) {
        if (Test-Path (Join-Path $dir 'token.txt')) { $DashToken = (Get-Content (Join-Path $dir 'token.txt') -Raw).Trim() }
        else {
            $DashToken = ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N'))
            Write-Host "Generated a new dashboard token (use the SAME token on every machine; pass -DashToken next time)." -ForegroundColor Yellow
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'token.txt'), $DashToken, (New-Object System.Text.UTF8Encoding($false)))
    icacls $dir /inheritance:r /grant 'Administrators:(OI)(CI)F' /grant 'SYSTEM:(OI)(CI)F' | Out-Null

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\agent.ps1`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'ServerDashAgent' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName 'ServerDashAgent'
}

Step 'Expose agent on the tailnet (HTTPS via tailscale serve)' {
    $ts = 'C:\Program Files\Tailscale\tailscale.exe'
    & $ts serve --bg $Port
}

$ts = 'C:\Program Files\Tailscale\tailscale.exe'
$ip = (& $ts ip -4) | Select-Object -First 1
$st = (& $ts status --json | ConvertFrom-Json)
$dns = $st.Self.DNSName.TrimEnd('.')
Write-Host ''
Write-Host '================ ServerDash setup complete ================' -ForegroundColor Green
Write-Host "Machine:        $env:COMPUTERNAME"
Write-Host "Tailscale IPv4: $ip"
Write-Host "Agent URL:      https://$dns/api/status"
Write-Host "Dashboard token file: C:\ProgramData\ServerDash\token.txt"
Write-Host ''
Write-Host 'Last step: add this machine to servers.json in the dashboard repo:' -ForegroundColor Yellow
Write-Host ("  { ""name"": ""$($env:COMPUTERNAME.ToLower())"", ""dns"": ""$dns"", ""location"": """", ""notes"": """" }")
