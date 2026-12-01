# Run as Administrator. Updates the SecAgent Claude token.

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Must run as Administrator to write SecAgent settings."; exit 1 }

$sec = Read-Host -AsSecureString "Cole o novo token (nao sera ecoado) e aperte Enter"
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $token = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

if ([string]::IsNullOrWhiteSpace($token)) { Write-Error "Token vazio."; exit 1 }
if (-not $token.StartsWith('sk-ant-oat')) {
    Write-Warning "Token nao comeca com 'sk-ant-oat' (formato esperado de OAuth). Continuando assim mesmo."
}

$token = $token.Trim()
$key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
try {
    $settings = $key.CreateSubKey('SOFTWARE\SecAgent')
    try { $settings.SetValue('ClaudeToken', $token, 'String') } finally { $settings.Dispose() }
} finally { $key.Dispose() }

foreach ($scope in 'User', 'Machine') {
    if ([Environment]::GetEnvironmentVariable('CLAUDE_CODE_OAUTH_TOKEN', $scope) -ceq $token) {
        [Environment]::SetEnvironmentVariable('CLAUDE_CODE_OAUTH_TOKEN', $null, $scope)
    }
}
Write-Output "Token salvo na configuracao do SecAgent."
$token = $null

# Reinicia o SecAgent (se instalado e rodando) para ler o novo token.
$svc = Get-Service -Name SecAgent -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    Write-Output "Reiniciando SecAgent para usar o novo token..."
    Restart-Service -Name SecAgent -Force
    Start-Sleep -Seconds 2
    Get-Service -Name SecAgent | Format-Table Name, Status
}
