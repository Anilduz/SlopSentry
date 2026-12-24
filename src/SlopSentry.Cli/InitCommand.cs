using System.Text.Json;
using System.Text.Json.Nodes;

namespace SlopSentry.Cli;

/// <summary>
/// Implements <c>slopsentry init</c>: one-command idempotent setup for Claude Code hooks,
/// Cursor / VS Code MCP server configs, and GitHub Actions PR workflows.
/// </summary>
internal static class InitCommand
{
    private static readonly JsonSerializerOptions PrettyJson = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private const string WorkflowTemplate = """
        name: SlopSentry Package Audit

        on:
          pull_request:

        permissions:
          contents: read
          pull-requests: write

        jobs:
          slopsentry:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  fetch-depth: 0

              - uses: Anilduz/SlopSentry@v0.2.0
                with:
                  path: .
                  changed-only: true
                  base-ref: origin/${{ github.base_ref }}
                  fail-on: block
                  comment-on-pr: true
        """;

    public static async Task<int> RunAsync(Arguments a, string baseDir, TextWriter stdout, CancellationToken ct)
    {
        var all = a.Has("--all");
        var claude = all || a.Has("--claude");
        var cursor = all || a.Has("--cursor");
        var vscode = all || a.Has("--vscode");
        var ghAction = all || a.Has("--github-action");
        var force = a.Has("--force");

        if (!claude && !cursor && !vscode && !ghAction)
        {
            throw new UsageException("init needs at least one target: --claude, --cursor, --vscode, --github-action, or --all.");
        }

        var root = a.Positionals.Count > 0 ? Path.GetFullPath(a.Positionals[0]) : baseDir;
        Directory.CreateDirectory(root);

        if (claude)
        {
            var path = Path.Combine(root, ".claude", "settings.json");
            var changed = await ConfigureClaudeHookAsync(path, ct);
            await stdout.WriteLineAsync(changed
                ? $"configured Claude Code PreToolUse hook: {path}"
                : $"Claude Code PreToolUse hook already present: {path}");
        }

        if (cursor)
        {
            var path = Path.Combine(root, ".cursor", "mcp.json");
            var changed = await ConfigureMcpJsonAsync(path, rootKey: "mcpServers", includeStdioType: false, ct);
            await stdout.WriteLineAsync(changed
                ? $"configured Cursor MCP server: {path}"
                : $"Cursor MCP server already present: {path}");
        }

        if (vscode)
        {
            var path = Path.Combine(root, ".vscode", "mcp.json");
            var changed = await ConfigureMcpJsonAsync(path, rootKey: "servers", includeStdioType: true, ct);
            await stdout.WriteLineAsync(changed
                ? $"configured VS Code MCP server: {path}"
                : $"VS Code MCP server already present: {path}");
        }

        if (ghAction)
        {
            var path = Path.Combine(root, ".github", "workflows", "slopsentry.yml");
            var changed = await ConfigureGitHubActionAsync(path, force, ct);
            await stdout.WriteLineAsync(changed
                ? $"created GitHub Actions workflow: {path}"
                : $"GitHub Actions workflow already exists (pass --force to overwrite): {path}");
        }

        return ExitCodes.Ok;
    }

    private static async Task<bool> ConfigureClaudeHookAsync(string path, CancellationToken ct)
    {
        var root = await ReadOrCreateJsonObjectAsync(path, ct);
        if (root["hooks"] is not JsonObject hooks)
        {
            hooks = new JsonObject();
            root["hooks"] = hooks;
        }
        if (hooks["PreToolUse"] is not JsonArray preToolUse)
        {
            preToolUse = new JsonArray();
            hooks["PreToolUse"] = preToolUse;
        }

        var alreadyPresent = preToolUse.Any(item =>
            item is JsonObject obj
            && obj["hooks"] is JsonArray inner
            && inner.Any(h => h is JsonObject ho
                && string.Equals(ho["command"]?.GetValue<string>(), "slopsentry hook", StringComparison.Ordinal)));

        if (alreadyPresent)
        {
            return false;
        }

        preToolUse.Add(new JsonObject
        {
            ["matcher"] = "Bash|PowerShell|Edit|MultiEdit|Write",
            ["hooks"] = new JsonArray(new JsonObject
            {
                ["type"] = "command",
                ["command"] = "slopsentry hook",
                ["timeout"] = 30,
            }),
        });

        await WriteJsonAsync(path, root, ct);
        return true;
    }

    private static async Task<bool> ConfigureMcpJsonAsync(string path, string rootKey, bool includeStdioType, CancellationToken ct)
    {
        var root = await ReadOrCreateJsonObjectAsync(path, ct);
        if (root[rootKey] is not JsonObject servers)
        {
            servers = new JsonObject();
            root[rootKey] = servers;
        }

        if (servers.ContainsKey("slopsentry"))
        {
            return false;
        }

        var entry = new JsonObject();
        if (includeStdioType)
        {
            entry["type"] = "stdio";
        }
        entry["command"] = "slopsentry";
        entry["args"] = new JsonArray("mcp");
        servers["slopsentry"] = entry;

        await WriteJsonAsync(path, root, ct);
        return true;
    }

    private static async Task<bool> ConfigureGitHubActionAsync(string path, bool force, CancellationToken ct)
    {
        if (File.Exists(path) && !force)
        {
            return false;
        }
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllTextAsync(path, WorkflowTemplate + Environment.NewLine, ct);
        return true;
    }

    private static async Task<JsonObject> ReadOrCreateJsonObjectAsync(string path, CancellationToken ct)
    {
        if (!File.Exists(path))
        {
            return new JsonObject();
        }
        var content = await File.ReadAllTextAsync(path, ct);
        if (string.IsNullOrWhiteSpace(content))
        {
            return new JsonObject();
        }
        try
        {
            return JsonNode.Parse(content) as JsonObject
                ?? throw new InvalidOperationException($"{path} does not contain a JSON object.");
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"Could not parse existing JSON in {path}: {ex.Message}");
        }
    }

    private static async Task WriteJsonAsync(string path, JsonObject root, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllTextAsync(path, root.ToJsonString(PrettyJson) + Environment.NewLine, ct);
    }
}
