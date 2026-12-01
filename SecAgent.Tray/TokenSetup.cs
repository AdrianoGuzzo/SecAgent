using Microsoft.Win32;

namespace SecAgent.Tray;

public static class TokenSetup
{
    public const string TokenPrefix = "sk-ant-oat";

    public static bool IsConfigured() => IsConfigured(() =>
    {
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.OpenSubKey(@"SOFTWARE\SecAgent");
            return key?.GetValue("ClaudeToken") as string;
        }
        catch (UnauthorizedAccessException) { return null; }
        catch (System.Security.SecurityException) { return null; }
    });

    public static bool IsConfigured(Func<string?> readToken)
        => readToken()?.StartsWith(TokenPrefix, StringComparison.Ordinal) == true;

    public static string? DetectClaudeExe()
        => DetectClaudeExe(Environment.GetEnvironmentVariable, File.Exists);

    /// <summary>
    /// Localiza o claude.exe como o instalador: caminho padrão do Claude Code
    /// (%USERPROFILE%\.local\bin) e depois o PATH. Null se não achar.
    /// </summary>
    public static string? DetectClaudeExe(Func<string, string?> getEnv, Func<string, bool> fileExists)
    {
        var profile = getEnv("USERPROFILE");
        if (!string.IsNullOrEmpty(profile))
        {
            var candidate = Path.Combine(profile, ".local", "bin", "claude.exe");
            if (fileExists(candidate)) return candidate;
        }

        foreach (var dir in (getEnv("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(dir.Trim().Trim('"'), "claude.exe");
                if (fileExists(candidate)) return candidate;
            }
            catch (ArgumentException) { /* entrada malformada no PATH */ }
        }
        return null;
    }
}
