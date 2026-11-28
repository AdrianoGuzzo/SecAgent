using System.Text;

namespace SecAgent.Tray.Core;

/// <summary>Salva o token do SecAgent e reinicia o serviço em PowerShell elevado.</summary>
internal static class TokenSaveScriptBuilder
{
    public const int ExitInvalidToken = 2;

    public static string Build(string tempFile, string serviceName = "SecAgent")
    {
        var f = tempFile.Replace("'", "''");
        return string.Join("\n",
            "$ErrorActionPreference = 'Stop'",
            "try {",
            $"  $f = '{f}'",
            "  $t = (Get-Content -LiteralPath $f -Raw)",
            "  Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue",
            "  if ($null -eq $t) { exit " + ExitInvalidToken + " }",
            "  $t = $t.Trim()",
            "  if ([string]::IsNullOrWhiteSpace($t)) { exit " + ExitInvalidToken + " }",
            "  $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')",
            "  try {",
            @"    $settings = $key.CreateSubKey('SOFTWARE\SecAgent')",
            "    try { $settings.SetValue('ClaudeToken', $t, 'String') } finally { $settings.Dispose() }",
            "  } finally { $key.Dispose() }",
            "  foreach ($scope in 'User', 'Machine') {",
            "    if ([Environment]::GetEnvironmentVariable('CLAUDE_CODE_OAUTH_TOKEN', $scope) -ceq $t) {",
            "      [Environment]::SetEnvironmentVariable('CLAUDE_CODE_OAUTH_TOKEN', $null, $scope)",
            "    }",
            "  }",
            "} catch { exit 1 }",
            // O restart é best-effort: o serviço pode não estar instalado (dev).
            $"Restart-Service {serviceName} -ErrorAction SilentlyContinue",
            "exit 0");
    }

    /// <summary>
    /// Argumentos do powershell.exe com <c>-EncodedCommand</c> (UTF-16LE base64):
    /// sem escape de aspas na linha de comando.
    /// </summary>
    public static string PowerShellArguments(string script)
        => "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand " +
           Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
}

/// <summary>Linha de comando do "claude setup-token" em um terminal que fica aberto.</summary>
internal static class ClaudeSetupCommand
{
    public static string CmdArguments(string claudeExe)
        => $"/k \"\"{claudeExe.Trim().Trim('"')}\" setup-token\"";
}
