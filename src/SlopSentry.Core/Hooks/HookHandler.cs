using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SlopSentry.Manifests;

namespace SlopSentry.Hooks;

/// <summary>What to do when the worst finding is a warning rather than a block.</summary>
public enum WarnAction
{
    /// <summary>Escalate to the user with Claude Code's permission prompt.</summary>
    Ask,
    /// <summary>Say nothing and let the normal permission flow decide.</summary>
    Allow,
    /// <summary>Treat warnings like blocks.</summary>
    Deny,
}

public sealed record HookResult(string? Stdout, int ExitCode, IReadOnlyList<PackageReport> Reports)
{
    public static HookResult Silent { get; } = new(null, 0, []);

    /// <summary>Diagnostic for stderr, if any.</summary>
    public string? Error { get; init; }
}

/// <summary>
/// Implements a Claude Code PreToolUse hook. Reads the hook input JSON, finds packages the tool call would add
/// (shell installs, or PackageReference lines written into project files) and answers with a permission decision:
/// <code>{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"..."}}</code>
/// Calls that add no packages get no output, which leaves the decision to Claude Code's normal permission flow.
/// See https://code.claude.com/docs/en/hooks for the schema.
/// </summary>
public sealed class HookHandler(Func<IReadOnlyList<PackageQuery>, CancellationToken, Task<IReadOnlyList<PackageReport>>> analyze, WarnAction onWarn = WarnAction.Ask)
{
    public static IReadOnlyList<PackageQuery> ExtractPackages(JsonNode input)
    {
        var tool = Str(input["tool_name"]) ?? "";
        var toolInput = input["tool_input"] as JsonObject;
        var cwd = Str(input["cwd"]);
        if (toolInput is null)
        {
            return [];
        }

        switch (tool)
        {
            case "Bash" or "PowerShell" or "shell" or "run_shell_command":
            {
                var command = Str(toolInput["command"]);
                return command is null
                    ? []
                    : CommandParser.Parse(command)
                        .Select(i => new PackageQuery(i.Id, i.Version, new SourceLocation(i.Via), i.Ecosystem))
                        .ToList();
            }
            case "Write":
            {
                var path = Str(toolInput["file_path"]);
                var content = Str(toolInput["content"]);
                if (path is null || content is null || !ManifestReader.IsManifestPath(path))
                {
                    return [];
                }
                return Added(path, ManifestReader.Parse(content, path), ExistingIds(path, cwd));
            }
            case "Edit":
            {
                var path = Str(toolInput["file_path"]);
                if (path is null || !ManifestReader.IsManifestPath(path))
                {
                    return [];
                }
                var before = ManifestReader.Parse(Str(toolInput["old_string"]) ?? "").Select(r => r.Id);
                var after = ManifestReader.Parse(Str(toolInput["new_string"]) ?? "", path);
                return Added(path, after, ExistingIds(path, cwd).Concat(before));
            }
            case "MultiEdit":
            {
                var path = Str(toolInput["file_path"]);
                if (path is null || !ManifestReader.IsManifestPath(path) || toolInput["edits"] is not JsonArray edits)
                {
                    return [];
                }
                var before = edits.SelectMany(e => ManifestReader.Parse(Str(e?["old_string"]) ?? "")).Select(r => r.Id);
                var after = edits.SelectMany(e => ManifestReader.Parse(Str(e?["new_string"]) ?? "", path)).ToList();
                return Added(path, after, ExistingIds(path, cwd).Concat(before));
            }
            default:
                return [];
        }
    }

    public async Task<HookResult> HandleAsync(string stdin, CancellationToken ct = default)
    {
        JsonNode? input;
        try
        {
            input = JsonNode.Parse(stdin);
        }
        catch (JsonException ex)
        {
            // Exit code 1 is a non-blocking error in Claude Code: the call proceeds and stderr is shown in verbose mode.
            return new HookResult(null, 1, []) { Error = $"slopsentry hook: input is not JSON: {ex.Message}" };
        }
        if (input is not JsonObject)
        {
            return HookResult.Silent;
        }

        var queries = ExtractPackages(input);
        if (queries.Count == 0)
        {
            return HookResult.Silent;
        }

        var reports = await analyze(queries, ct).ConfigureAwait(false);
        var worst = reports.Count == 0 ? Severity.Pass : reports.Max(r => r.Verdict);

        string? decision = worst switch
        {
            Severity.Block => "deny",
            Severity.Warn => onWarn switch
            {
                WarnAction.Ask => "ask",
                WarnAction.Deny => "deny",
                _ => null,
            },
            _ => null,
        };
        if (decision is null)
        {
            return new HookResult(null, 0, reports);
        }

        var output = new JsonObject
        {
            ["hookSpecificOutput"] = new JsonObject
            {
                ["hookEventName"] = "PreToolUse",
                ["permissionDecision"] = decision,
                ["permissionDecisionReason"] = BuildReason(reports, decision),
            },
        };
        var json = output.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        return new HookResult(json, 0, reports);
    }

    internal static string BuildReason(IReadOnlyList<PackageReport> reports, string decision)
    {
        var sb = new StringBuilder();
        sb.Append(decision == "deny" ? "SlopSentry blocked this package install." : "SlopSentry flagged this package install.");
        foreach (var report in reports.Where(r => r.Verdict >= Severity.Warn))
        {
            sb.Append($"\n- {report.Query}: ");
            sb.Append(string.Join(" ", report.Findings.Where(f => f.Severity >= Severity.Warn).Select(f => f.Message)));
            if (report.Suggestion is { } suggestion)
            {
                sb.Append($" Did you mean '{suggestion}'?");
            }
        }
        var registries = string.Join(" / ", reports.Select(r => r.Query.Ecosystem.DefaultRegistryName()).Distinct(StringComparer.Ordinal));
        if (string.IsNullOrEmpty(registries))
        {
            registries = "nuget.org";
        }
        sb.Append(decision == "deny"
            ? $"\nDo not retry with a similar name. Verify the package on {registries}, use the suggested package, or ask the user. If it is intended (e.g. an internal package), add it to .slopsentry-allow."
            : "\nConfirm the package is the one you intend before installing.");
        return sb.ToString();
    }

    private static string? Str(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var s) ? s : null;

    private static IReadOnlyList<PackageQuery> Added(string path, IEnumerable<ManifestReference> after, IEnumerable<string> existing)
    {
        var known = new HashSet<string>(existing, StringComparer.OrdinalIgnoreCase);
        return after
            .Where(r => !known.Contains(r.Id))
            .DistinctBy(r => r.Id, StringComparer.OrdinalIgnoreCase)
            .Select(r => r.ToQuery() with { Location = new SourceLocation(path, r.Line) })
            .ToList();
    }

    private static IEnumerable<string> ExistingIds(string path, string? cwd)
    {
        var full = Path.IsPathRooted(path) || cwd is null ? path : Path.Combine(cwd, path);
        try
        {
            return File.Exists(full) ? ManifestReader.ReadFile(full).Select(r => r.Id).ToList() : [];
        }
        catch (IOException)
        {
            return [];
        }
    }
}
