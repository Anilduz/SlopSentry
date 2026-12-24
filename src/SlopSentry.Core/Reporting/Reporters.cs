using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SlopSentry.Reporting;

public enum OutputFormat
{
    Text,
    Json,
    Sarif,
    MsBuild,
    Markdown,
}

public static class Reporter
{
    // Relaxed escaping keeps apostrophes and non-ASCII ids readable; the output is never embedded in HTML.
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string Render(IReadOnlyList<PackageReport> reports, OutputFormat format, string? baseDirectory = null, Severity failAt = Severity.Block) => format switch
    {
        OutputFormat.Json => Json(reports),
        OutputFormat.Sarif => Sarif(reports, baseDirectory),
        OutputFormat.MsBuild => MsBuild(reports, failAt),
        OutputFormat.Markdown => Markdown(reports, baseDirectory),
        _ => Text(reports),
    };

    /// <summary>Markdown summary table designed for GitHub Pull Request comments.</summary>
    public static string Markdown(IReadOnlyList<PackageReport> reports, string? baseDirectory = null)
    {
        var blocked = reports.Count(r => r.Verdict == Severity.Block);
        var warned = reports.Count(r => r.Verdict == Severity.Warn);
        var sb = new StringBuilder();
        var icon = blocked > 0 ? "🛑" : warned > 0 ? "⚠️" : "✅";
        sb.AppendLine($"### {icon} SlopSentry Package Audit");
        sb.AppendLine();
        sb.AppendLine($"**{reports.Count}** package(s) checked: **{blocked}** blocked, **{warned}** warning(s).");

        if (reports.Count == 0)
        {
            return sb.ToString();
        }

        sb.AppendLine();
        sb.AppendLine("| Verdict | Ecosystem | Package | Details | Suggestion |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var r in reports)
        {
            var badge = r.Verdict switch
            {
                Severity.Block => "🛑 `BLOCK`",
                Severity.Warn => "⚠️ `WARN`",
                Severity.Info => "ℹ️ `INFO`",
                _ => "✅ `OK`",
            };
            var pkg = r.Query.Version is null ? $"`{r.Query.Id}`" : $"`{r.Query.Id}@{r.Query.Version}`";
            if (r.Query.Location is { File.Length: > 0 } loc && LooksLikeFile(loc.File))
            {
                var rel = ToUri(loc.File, baseDirectory);
                pkg += loc.Line > 0 ? $"<br/><sub>`{rel}:{loc.Line}`</sub>" : $"<br/><sub>`{rel}`</sub>";
            }
            var details = r.Allowlisted
                ? "Allowlisted"
                : r.Findings.Count == 0
                    ? "Verified"
                    : string.Join("<br/>", r.Findings.Select(f => $"`{f.RuleId}` {EscapeMd(f.Message)}"));
            var suggestion = r.Suggestion is null ? "—" : $"`{r.Suggestion}`";
            sb.AppendLine($"| {badge} | `{r.Query.Ecosystem.ToShortName()}` | {pkg} | {details} | {suggestion} |");
        }
        return sb.ToString();
    }

    private static string EscapeMd(string text) => text.Replace("|", "\\|").Replace("\r", "").Replace("\n", " ");

    public static string Text(IReadOnlyList<PackageReport> reports)
    {
        var sb = new StringBuilder();
        foreach (var report in reports)
        {
            var label = report.Verdict switch
            {
                Severity.Block => "BLOCK",
                Severity.Warn => "WARN ",
                Severity.Info => "INFO ",
                _ => "OK   ",
            };
            sb.Append($"{label} {report.Query}");
            if (report.Facts?.ResolvedVersion is { } resolved && report.Query.Version is null)
            {
                sb.Append($" (latest {resolved})");
            }
            if (report.Query.Location is { File.Length: > 0 } location)
            {
                sb.Append(location.Line > 0 ? $"  [{location.File}:{location.Line}]" : $"  [{location.File}]");
            }
            if (report.Allowlisted)
            {
                sb.Append("  allowlisted");
            }
            sb.AppendLine();
            foreach (var finding in report.Findings)
            {
                sb.AppendLine($"      {finding.RuleId} {finding.Severity.ToString().ToLowerInvariant()}: {finding.Message}");
                if (finding.Suggestion is not null)
                {
                    sb.AppendLine($"      did you mean: {finding.Suggestion}");
                }
            }
        }
        var blocked = reports.Count(r => r.Verdict == Severity.Block);
        var warned = reports.Count(r => r.Verdict == Severity.Warn);
        sb.AppendLine($"{reports.Count} package(s) checked: {blocked} blocked, {warned} warning(s).");
        return sb.ToString();
    }

    public static string Json(IReadOnlyList<PackageReport> reports)
    {
        var array = new JsonArray();
        foreach (var report in reports)
        {
            var facts = report.Facts;
            array.Add(new JsonObject
            {
                ["id"] = report.Query.Id,
                ["ecosystem"] = report.Query.Ecosystem.ToShortName(),
                ["requestedVersion"] = report.Query.Version,
                ["verdict"] = report.Verdict.ToString().ToLowerInvariant(),
                ["allowlisted"] = report.Allowlisted,
                ["suggestion"] = report.Suggestion,
                ["location"] = report.Query.Location is { } l ? new JsonObject { ["file"] = l.File, ["line"] = l.Line } : null,
                ["facts"] = facts is null ? null : new JsonObject
                {
                    ["exists"] = facts.Exists,
                    ["resolvedVersion"] = facts.ResolvedVersion,
                    ["latestListedVersion"] = facts.LatestListedVersion,
                    ["firstPublished"] = facts.FirstPublished?.ToString("O"),
                    ["totalDownloads"] = facts.TotalDownloads,
                    ["verified"] = facts.Verified,
                    ["owners"] = new JsonArray(facts.Owners.Select(o => (JsonNode?)o).ToArray()),
                    ["versionCount"] = facts.VersionCount,
                },
                ["findings"] = new JsonArray(report.Findings.Select(f => (JsonNode?)new JsonObject
                {
                    ["rule"] = f.RuleId,
                    ["severity"] = f.Severity.ToString().ToLowerInvariant(),
                    ["message"] = f.Message,
                    ["suggestion"] = f.Suggestion,
                }).ToArray()),
            });
        }
        var root = new JsonObject
        {
            ["tool"] = "slopsentry",
            ["verdict"] = (reports.Count == 0 ? Severity.Pass : reports.Max(r => r.Verdict)).ToString().ToLowerInvariant(),
            ["packages"] = array,
        };
        return root.ToJsonString(JsonOptions);
    }

    /// <summary>SARIF 2.1.0, suitable for GitHub code scanning upload.</summary>
    public static string Sarif(IReadOnlyList<PackageReport> reports, string? baseDirectory = null)
    {
        var results = new JsonArray();
        foreach (var report in reports)
        {
            foreach (var finding in report.Findings.Where(f => f.Severity >= Severity.Info))
            {
                var message = finding.Message + (finding.Suggestion is null ? "" : $" Did you mean '{finding.Suggestion}'?");
                var result = new JsonObject
                {
                    ["ruleId"] = finding.RuleId,
                    ["ruleIndex"] = Rules.All.ToList().FindIndex(r => r.Id == finding.RuleId),
                    ["level"] = finding.Severity switch
                    {
                        Severity.Block => "error",
                        Severity.Warn => "warning",
                        _ => "note",
                    },
                    ["message"] = new JsonObject { ["text"] = message },
                    ["partialFingerprints"] = new JsonObject
                    {
                        ["slopsentry/package/v1"] = $"{finding.RuleId}:{report.Query.Id.ToLowerInvariant()}",
                    },
                    ["properties"] = new JsonObject
                    {
                        ["packageId"] = report.Query.Id,
                        ["ecosystem"] = report.Query.Ecosystem.ToShortName(),
                        ["packageVersion"] = report.Query.Version,
                    },
                };
                if (report.Query.Location is { File.Length: > 0 } location && LooksLikeFile(location.File))
                {
                    var region = new JsonObject { ["startLine"] = Math.Max(1, location.Line) };
                    result["locations"] = new JsonArray(new JsonObject
                    {
                        ["physicalLocation"] = new JsonObject
                        {
                            ["artifactLocation"] = new JsonObject { ["uri"] = ToUri(location.File, baseDirectory) },
                            ["region"] = region,
                        },
                    });
                }
                results.Add(result);
            }
        }

        var version = typeof(Reporter).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        var rules = new JsonArray(Rules.All.Select(r => (JsonNode?)new JsonObject
        {
            ["id"] = r.Id,
            ["name"] = r.Name,
            ["shortDescription"] = new JsonObject { ["text"] = r.Description },
            ["helpUri"] = Rules.HelpUriBase,
            ["defaultConfiguration"] = new JsonObject
            {
                ["level"] = r.DefaultSeverity == Severity.Block ? "error" : "warning",
            },
            ["properties"] = new JsonObject { ["tags"] = new JsonArray("security", "supply-chain") },
        }).ToArray());

        var sarif = new JsonObject
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new JsonArray(new JsonObject
            {
                ["tool"] = new JsonObject
                {
                    ["driver"] = new JsonObject
                    {
                        ["name"] = "SlopSentry",
                        ["semanticVersion"] = version,
                        ["informationUri"] = "https://github.com/Anilduz/SlopSentry",
                        ["rules"] = rules,
                    },
                },
                ["results"] = results,
            }),
        };
        return sarif.ToJsonString(JsonOptions);
    }

    /// <summary>
    /// Canonical MSBuild diagnostics ("file(line): error CODE: message") so Exec turns them into build errors.
    /// Findings at or above <paramref name="failAt"/> become errors, the rest warnings. Pass a value above
    /// <see cref="Severity.Block"/> to never fail.
    /// </summary>
    public static string MsBuild(IReadOnlyList<PackageReport> reports, Severity failAt = Severity.Block)
    {
        var sb = new StringBuilder();
        foreach (var report in reports)
        {
            foreach (var finding in report.Findings.Where(f => f.Severity >= Severity.Warn))
            {
                var origin = report.Query.Location is { File.Length: > 0 } l
                    ? (l.Line > 0 ? $"{l.File}({l.Line})" : l.File)
                    : "SlopSentry";
                var kind = finding.Severity >= failAt ? "error" : "warning";
                var text = finding.Message + (finding.Suggestion is null ? "" : $" Did you mean '{finding.Suggestion}'?");
                sb.AppendLine($"{origin}: {kind} {finding.RuleId}: {text}");
            }
        }
        return sb.ToString();
    }

    private static bool LooksLikeFile(string file) => file.Contains('.') || file.Contains('/') || file.Contains('\\');

    private static string ToUri(string file, string? baseDirectory)
    {
        var path = file;
        if (baseDirectory is not null && Path.IsPathRooted(file))
        {
            var relative = Path.GetRelativePath(baseDirectory, file);
            if (!relative.StartsWith("..", StringComparison.Ordinal))
            {
                path = relative;
            }
        }
        return path.Replace('\\', '/');
    }
}
