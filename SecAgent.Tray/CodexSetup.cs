using System.Diagnostics;
using System.Security.Principal;

namespace SecAgent.Tray;

[System.Diagnostics.CodeAnalysis.ExcludeFromCodeCoverage(Justification = "Login interativo elevado")]
internal static class CodexSetup
{
    internal const string Argument = "--configure-codex";

    internal static void Run()
    {
        const string title = "Configurar Codex (OpenAI)";
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            MessageBox.Show("Abra a configuração pelo painel e autorize a elevação do Windows.", title);
            return;
        }

        if (!File.Exists(CodexPaths.Executable))
        {
            MessageBox.Show($"Instale o codex.exe oficial neste caminho e tente novamente:\n{CodexPaths.Executable}", title);
            return;
        }

        try
        {
            Directory.CreateDirectory(CodexPaths.Home);
            var start = new ProcessStartInfo(CodexPaths.Executable)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(CodexPaths.Executable)!
            };
            foreach (var arg in new[]
            {
                "login", "--device-auth", "-c", "cli_auth_credentials_store=\"file\"",
                "-c", "forced_login_method=\"chatgpt\""
            })
                start.ArgumentList.Add(arg);
            start.Environment["CODEX_HOME"] = CodexPaths.Home;
            start.Environment.Remove("OPENAI_API_KEY");
            start.Environment.Remove("CODEX_API_KEY");
            start.Environment.Remove("CODEX_ACCESS_TOKEN");

            using var login = Process.Start(start);
            login?.WaitForExit();
            MessageBox.Show(login?.ExitCode == 0
                ? "Login concluído. Volte ao painel para iniciar uma análise com o Codex."
                : "O login do Codex não foi concluído.", title);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show("Não foi possível iniciar o login do Codex.", title, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
