namespace SecAgent.Contracts;

public static class CodexPaths
{
    public static string Executable => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenAI", "Codex", "codex.exe");

    public static string Home => Path.Combine(Environment.SystemDirectory, "config", "systemprofile",
        "AppData", "Local", "SecAgent", "codex");
}
