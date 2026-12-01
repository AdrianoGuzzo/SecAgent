# Run as Administrator.
# - Stops/deletes the temporary SecAgentSpike (if present)
# - Prompts for a SecAgent Claude token if needed
# - Registers SecAgent as a Windows Service running under LocalSystem
# - Sets start type to 'auto' (starts at boot)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Must run as Administrator."; exit 1 }

$serviceName = 'SecAgent'
$exePath = Join-Path $PSScriptRoot 'bin\publish\SecAgent.Service.exe'

if (-not (Test-Path $exePath)) {
    Write-Error "Binary not found at $exePath. Run 'dotnet publish' first."
    exit 1
}

$key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
try {
    $settings = $key.OpenSubKey('SOFTWARE\SecAgent')
    try { $hasToken = $settings -and $settings.GetValue('ClaudeToken') } finally {
        if ($settings) { $settings.Dispose() }
    }
} finally { $key.Dispose() }
if (-not $hasToken) {
    & (Join-Path $PSScriptRoot 'update-token.ps1')
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}

# Tear down the temporary spike if present
$spike = Get-Service -Name 'SecAgentSpike' -ErrorAction SilentlyContinue
if ($spike) {
    Write-Output "Stopping and deleting SecAgentSpike (replaced by SecAgent)"
    if ($spike.Status -ne 'Stopped') { Stop-Service -Name 'SecAgentSpike' -Force }
    & sc.exe delete 'SecAgentSpike' | Out-Null
    Start-Sleep -Seconds 2
}

# Tear down previous SecAgent if present
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Output "Stopping and deleting existing $serviceName"
    if ($existing.Status -ne 'Stopped') { Stop-Service -Name $serviceName -Force }
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
}

Write-Output "Registering $serviceName as Windows Service (LocalSystem, auto-start)"
$null = & sc.exe create $serviceName binPath= "`"$exePath`"" start= auto obj= LocalSystem DisplayName= "SecAgent (Security monitoring + Claude analysis)"
& sc.exe description $serviceName "Daily Windows security configuration scan with AI-driven analysis via Claude Code subscription." | Out-Null

# Failure recovery: restart on crash after 60s, three attempts within 24h
& sc.exe failure $serviceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

Write-Output "Starting $serviceName"
Start-Service -Name $serviceName
Start-Sleep -Seconds 3
Get-Service -Name $serviceName | Format-Table Name, Status, StartType
Write-Output ""
Write-Output "Done. Watch scans in C:\ProgramData\SecAgent\scans and reports in C:\ProgramData\SecAgent\reports"
Write-Output "First scan + Claude analysis runs immediately (~3 min). Subsequent scans every 24h."
