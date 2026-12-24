using System.Diagnostics;
using SlopSentry.Hooks;
using SlopSentry.Manifests;
using SlopSentry.Mcp;
using SlopSentry.NuGet;
using SlopSentry.Reporting;

namespace SlopSentry.Cli;

/// <summary>Exit codes, documented in the README.</summary>
internal static class ExitCodes
{
    public const int Ok = 0;
    public const int Warnings = 1;
    public const int Blocked = 2;
    public const int Usage = 64;
    public const int Internal = 70;
}

/// <summary>The CLI. Separate from Program so tests can run it with fake IO and a fixture HTTP handler.</summary>
internal sealed class App(TextReader stdin, TextWriter stdout, TextWriter stderr, HttpMessageHandler? handler = null, TimeProvider? clock = null)
{
    public const string Usage = """
        SlopSentry: vet NuGet, npm, and PyPI packages before an AI agent (or you) installs them.

        Usage:
          slopsentry check <id>[@version] [<id> ...] [--ecosystem nuget|npm|pypi] [--version <v>]
          slopsentry scan [<path>] [--changed] [--base <git-ref>]
          slopsentry hook [--on-warn ask|allow|deny]        Claude Code PreToolUse hook (JSON on stdin)
          slopsentry guard [--check-only] -- <command ...>  vet a shell command, then run it
          slopsentry mcp                                    run as a stdio MCP server (Cursor/Claude/Copilot)
          slopsentry init --claude|--cursor|--vscode|--github-action|--all
          slopsentry rules                                  list rule ids

        Options:
          -e, --ecosystem nuget|npm|pypi     registry for 'check' (or prefix ids with npm: / pypi: / nuget:)
          --format text|json|sarif|msbuild|markdown   output format (default text)
          --output <file>                    write the report to a file instead of stdout
          --fail-on block|warn|never         exit non-zero at this verdict (default block)
          --allowlist <file>                 allowlist (default: nearest .slopsentry-allow)
          --from-file <file>                 read id[@version] lines (check)
          --warn-age-days <n>                warn if first published less than n days ago (default 30)
          --block-age-days <n>               block if first published less than n days ago (default 3, 0 = off)
          --min-downloads <n>                warn below n total downloads (default 1000)
          --source <url>                     NuGet v3 service index (default https://api.nuget.org/v3/index.json)
          --npm-registry <url>               npm registry URL (default https://registry.npmjs.org/)
          --pypi-url <url>                   PyPI base URL (default https://pypi.org/)
          --no-osv                           skip OSV.dev vulnerability lookups
          --cache-dir <dir>                  HTTP cache directory
          --cache-ttl-hours <n>              cache lifetime (default 12)
          --no-cache                         don't read or write the cache

        Exit codes: 0 ok, 1 warnings (with --fail-on warn), 2 blocked, 64 usage error, 70 internal error.
        """;

    public async Task<int> RunAsync(string[] args, CancellationToken ct = default)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            await stdout.WriteLineAsync(Usage);
            return args.Length == 0 ? ExitCodes.Usage : ExitCodes.Ok;
        }
        if (args[0] == "--version")
        {
            await stdout.WriteLineAsync(typeof(App).Assembly.GetName().Version?.ToString(3));
            return ExitCodes.Ok;
        }

        try
        {
            var parsed = Arguments.Parse(args.Skip(1));
            if (parsed.Has("--help", "-h"))
            {
                await stdout.WriteLineAsync(Usage);
                return ExitCodes.Ok;
            }
            return args[0] switch
            {
                "check" => await CheckAsync(parsed, ct),
                "scan" => await ScanAsync(parsed, ct),
                "hook" => await HookAsync(parsed, ct),
                "guard" => await GuardAsync(parsed, ct),
                "mcp" => await McpAsync(parsed, ct),
                "init" => await InitCommand.RunAsync(parsed, Directory.GetCurrentDirectory(), stdout, ct),
                "rules" => await RulesAsync(),
                _ => throw new UsageException($"Unknown command '{args[0]}'. Run 'slopsentry --help'."),
            };
        }
        catch (UsageException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}");
            return ExitCodes.Usage;
        }
        catch (InvalidOperationException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}");
            return ExitCodes.Internal;
        }
    }

    private async Task<int> CheckAsync(Arguments a, CancellationToken ct)
    {
        var defaultEcosystem = PackageEcosystem.NuGet;
        if (a.Get("--ecosystem", "-e") is { } ecoArg)
        {
            if (!PackageEcosystemExtensions.TryParse(ecoArg, out defaultEcosystem))
            {
                throw new UsageException($"Unknown ecosystem '{ecoArg}'. Use nuget, npm, or pypi.");
            }
        }

        var queries = new List<PackageQuery>();
        foreach (var p in a.Positionals)
        {
            queries.Add(ParseSpec(p, a.Get("--version", "-v"), defaultEcosystem));
        }
        if (a.Get("--from-file") is { } listFile)
        {
            if (!File.Exists(listFile))
            {
                throw new UsageException($"File not found: {listFile}");
            }
            queries.AddRange(ReadSpecFile(listFile, defaultEcosystem));
        }
        if (queries.Count == 0)
        {
            throw new UsageException("check needs at least one package id.");
        }

        var analyzer = CreateAnalyzer(a, Directory.GetCurrentDirectory());
        var reports = await AnalyzeDedupedAsync(analyzer, queries, ct);
        await WriteReportAsync(a, reports, Directory.GetCurrentDirectory());
        return ExitCodeFor(a, reports);
    }

    private async Task<int> ScanAsync(Arguments a, CancellationToken ct)
    {
        var root = Path.GetFullPath(a.Positionals.FirstOrDefault() ?? ".");
        if (!Directory.Exists(root) && !File.Exists(root))
        {
            throw new UsageException($"Path not found: {root}");
        }
        var references = ManifestScanner.Scan(root);
        if (a.Has("--changed"))
        {
            references = ManifestScanner.OnlyNew(references, root, a.Get("--base") ?? "HEAD");
        }

        var baseDir = Directory.Exists(root) ? root : Path.GetDirectoryName(root)!;
        var analyzer = CreateAnalyzer(a, baseDir);
        var queries = references.Select(r => r.ToQuery()).ToList();
        var reports = await AnalyzeDedupedAsync(analyzer, queries, ct);
        await WriteReportAsync(a, reports, baseDir);
        return ExitCodeFor(a, reports);
    }

    private async Task<int> HookAsync(Arguments a, CancellationToken ct)
    {
        var onWarn = (a.Get("--on-warn") ?? "ask").ToLowerInvariant() switch
        {
            "ask" => WarnAction.Ask,
            "allow" => WarnAction.Allow,
            "deny" => WarnAction.Deny,
            var other => throw new UsageException($"--on-warn must be ask, allow or deny (got '{other}')."),
        };
        var input = await stdin.ReadToEndAsync(ct);

        // The hook input carries the project directory; use it to find the allowlist.
        var cwd = Directory.GetCurrentDirectory();
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(input)?["cwd"]?.GetValue<string>() is { Length: > 0 } hookCwd && Directory.Exists(hookCwd))
            {
                cwd = hookCwd;
            }
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException)
        {
            // HookHandler reports malformed input.
        }

        var analyzer = CreateAnalyzer(a, cwd);
        var handler = new HookHandler((queries, token) => AnalyzeDedupedAsync(analyzer, queries, token), onWarn);
        var result = await handler.HandleAsync(input, ct);
        if (result.Error is not null)
        {
            await stderr.WriteLineAsync(result.Error);
        }
        if (result.Stdout is not null)
        {
            await stdout.WriteLineAsync(result.Stdout);
        }
        return result.ExitCode;
    }

    private async Task<int> GuardAsync(Arguments a, CancellationToken ct)
    {
        var command = a.Passthrough.Count > 0 ? a.Passthrough : a.Positionals;
        if (command.Count == 0)
        {
            throw new UsageException("guard needs a command after '--', e.g. slopsentry guard -- dotnet add package Foo");
        }
        // After "--" we get argv (quote args with spaces back); otherwise a single command string.
        var commandLine = a.Passthrough.Count > 0 ? string.Join(' ', command.Select(QuoteIfNeeded)) : string.Join(' ', command);
        var intents = CommandParser.Parse(commandLine);
        if (intents.Count > 0)
        {
            var analyzer = CreateAnalyzer(a, Directory.GetCurrentDirectory());
            var reports = await AnalyzeDedupedAsync(analyzer, intents.Select(i => new PackageQuery(i.Id, i.Version, Ecosystem: i.Ecosystem)).ToList(), ct);
            await stderr.WriteAsync(Reporter.Text(reports));
            var code = ExitCodeFor(a, reports);
            if (code != ExitCodes.Ok)
            {
                await stderr.WriteLineAsync("slopsentry: command not run.");
                return code;
            }
        }
        if (a.Has("--check-only") || a.Passthrough.Count == 0)
        {
            return ExitCodes.Ok;
        }

        var psi = new ProcessStartInfo(command[0]) { UseShellExecute = false };
        foreach (var arg in command.Skip(1))
        {
            psi.ArgumentList.Add(arg);
        }
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {command[0]}.");
        await process.WaitForExitAsync(ct);
        return process.ExitCode;
    }

    private async Task<int> McpAsync(Arguments a, CancellationToken ct)
    {
        var cwd = Directory.GetCurrentDirectory();
        var analyzer = CreateAnalyzer(a, cwd);
        var server = new McpServer((queries, token) => AnalyzeDedupedAsync(analyzer, queries, token), cwd);
        await server.RunAsync(stdin, stdout, ct);
        return ExitCodes.Ok;
    }

    private async Task<int> RulesAsync()
    {
        foreach (var rule in Rules.All)
        {
            await stdout.WriteLineAsync($"{rule.Id}  {rule.DefaultSeverity.ToString().ToLowerInvariant(),-5}  {rule.Name}: {rule.Description}");
        }
        return ExitCodes.Ok;
    }

    private PackageAnalyzer CreateAnalyzer(Arguments a, string directory)
    {
        var defaults = new SentryOptions();
        var options = new SentryOptions
        {
            ServiceIndex = a.Get("--source") is { } source ? new Uri(source) : defaults.ServiceIndex,
            NpmRegistry = a.Get("--npm-registry") is { } npm ? new Uri(npm) : defaults.NpmRegistry,
            PyPiBaseUrl = a.Get("--pypi-url") is { } pypi ? new Uri(pypi) : defaults.PyPiBaseUrl,
            EnableOsvLookup = !a.Has("--no-osv"),
            WarnAgeDays = a.GetInt("--warn-age-days", 30),
            BlockAgeDays = a.GetInt("--block-age-days", 3),
            MinDownloads = a.GetLong("--min-downloads", 1_000),
            Clock = clock ?? TimeProvider.System,
        };

        IResponseCache? cache = null;
        if (!a.Has("--no-cache"))
        {
            var ttl = TimeSpan.FromHours(a.GetInt("--cache-ttl-hours", 12));
            cache = new DiskResponseCache(a.Get("--cache-dir") ?? DiskResponseCache.DefaultDirectory, ttl, options.Clock);
        }

        var http = handler is null ? NuGetFeedClient.CreateDefaultHttpClient() : new HttpClient(handler, disposeHandler: false);

        var allowlistPath = a.Get("--allowlist") ?? Allowlist.Discover(directory);
        Allowlist allowlist;
        if (allowlistPath is null)
        {
            allowlist = Allowlist.Empty;
        }
        else if (File.Exists(allowlistPath))
        {
            allowlist = Allowlist.Load(allowlistPath);
        }
        else
        {
            throw new UsageException($"Allowlist not found: {allowlistPath}");
        }
        return PackageAnalyzer.CreateMultiEcosystem(http, options, cache, allowlist);
    }

    /// <summary>Analyzes each distinct ecosystem/id/version once, then maps results back to every location.</summary>
    private static async Task<IReadOnlyList<PackageReport>> AnalyzeDedupedAsync(PackageAnalyzer analyzer, IReadOnlyList<PackageQuery> queries, CancellationToken ct)
    {
        var distinct = queries
            .Select(q => q with { Location = null })
            .DistinctBy(q => (q.Ecosystem, q.Id.ToLowerInvariant(), q.Version?.ToLowerInvariant()))
            .ToList();
        var analyzed = await analyzer.AnalyzeManyAsync(distinct, ct);
        var byKey = analyzed.ToDictionary(r => (r.Query.Ecosystem, r.Query.Id.ToLowerInvariant(), r.Query.Version?.ToLowerInvariant()));
        return queries.Select(q => byKey[(q.Ecosystem, q.Id.ToLowerInvariant(), q.Version?.ToLowerInvariant())] with { Query = q }).ToList();
    }

    private async Task WriteReportAsync(Arguments a, IReadOnlyList<PackageReport> reports, string baseDir)
    {
        var format = (a.Get("--format", "-f") ?? "text").ToLowerInvariant() switch
        {
            "text" => OutputFormat.Text,
            "json" => OutputFormat.Json,
            "sarif" => OutputFormat.Sarif,
            "msbuild" => OutputFormat.MsBuild,
            "markdown" or "md" => OutputFormat.Markdown,
            var other => throw new UsageException($"Unknown format '{other}'. Use text, json, sarif, msbuild or markdown."),
        };
        var failAt = FailOn(a) switch
        {
            "warn" => Severity.Warn,
            "never" => (Severity)int.MaxValue,
            _ => Severity.Block,
        };
        var rendered = Reporter.Render(reports, format, baseDir, failAt);
        if (a.Get("--output", "-o") is { } output)
        {
            await File.WriteAllTextAsync(output, rendered);
        }
        else if (!a.Has("--quiet", "-q") || format != OutputFormat.Text)
        {
            await stdout.WriteAsync(rendered);
        }
    }

    private static string FailOn(Arguments a)
    {
        var failOn = (a.Get("--fail-on") ?? "block").ToLowerInvariant();
        return failOn is "block" or "warn" or "never" ? failOn : throw new UsageException("--fail-on must be block, warn or never.");
    }

    private static int ExitCodeFor(Arguments a, IReadOnlyList<PackageReport> reports)
    {
        var failOn = FailOn(a);
        var worst = reports.Count == 0 ? Severity.Pass : reports.Max(r => r.Verdict);
        return (worst, failOn) switch
        {
            (_, "never") => ExitCodes.Ok,
            (Severity.Block, _) => ExitCodes.Blocked,
            (Severity.Warn, "warn") => ExitCodes.Warnings,
            _ => ExitCodes.Ok,
        };
    }

    internal static PackageQuery ParseSpec(string spec, string? version = null, PackageEcosystem defaultEcosystem = PackageEcosystem.NuGet)
    {
        var ecosystem = defaultEcosystem;
        var body = spec.Trim();

        var colon = body.IndexOf(':');
        if (colon > 0 && PackageEcosystemExtensions.TryParse(body[..colon], out var parsedEco))
        {
            ecosystem = parsedEco;
            body = body[(colon + 1)..].Trim();
        }

        // For scoped npm packages like "@types/node@20.0.0", skip the leading "@scope/".
        var searchFrom = ecosystem == PackageEcosystem.Npm && body.StartsWith('@')
            ? Math.Max(0, body.IndexOf('/') + 1)
            : 0;
        var at = body.IndexOf('@', searchFrom);
        if (at > 0)
        {
            return new PackageQuery(body[..at].Trim(), body[(at + 1)..].Trim(), Ecosystem: ecosystem);
        }

        if (ecosystem == PackageEcosystem.PyPi && body.Contains("==", StringComparison.Ordinal))
        {
            var eq = body.IndexOf("==", StringComparison.Ordinal);
            return new PackageQuery(body[..eq].Trim(), body[(eq + 2)..].Trim(), Ecosystem: ecosystem);
        }

        return new PackageQuery(body, version, Ecosystem: ecosystem);
    }

    /// <summary>
    /// Lines of "id", "id@version" or "id version" (blank lines and # comments ignored). The MSBuild targets write
    /// "id|version|project" lines, and "id|version|project|central" for Central Package Management versions,
    /// which fill in references that have no version of their own.
    /// </summary>
    internal static IReadOnlyList<PackageQuery> ReadSpecFile(string path, PackageEcosystem defaultEcosystem = PackageEcosystem.NuGet)
    {
        var queries = new List<PackageQuery>();
        var central = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            var parts = line.Split('|');
            var spec = parts[0].Trim();
            var versionField = parts.Length > 1 ? parts[1].Trim() : "";
            if (parts.Length > 3 && parts[3].Trim() == "central")
            {
                if (NuGet.VersionUtil.TryGetExact(versionField, out var centralVersion))
                {
                    central[spec] = centralVersion;
                }
                continue;
            }

            var words = spec.Split(' ', 2, StringSplitOptions.TrimEntries);
            string? version = NuGet.VersionUtil.TryGetExact(versionField, out var exact) ? exact
                : words.Length > 1 ? words[1]
                : null;
            var query = ParseSpec(words[0], version, defaultEcosystem);
            if (parts.Length > 2 && parts[2].Trim().Length > 0)
            {
                query = query with { Location = new SourceLocation(parts[2].Trim()) };
            }
            queries.Add(query);
        }
        return queries
            .Select(q => q.Ecosystem == PackageEcosystem.NuGet && q.Version is null && central.TryGetValue(q.Id, out var v) ? q with { Version = v } : q)
            .ToList();
    }

    private static string QuoteIfNeeded(string arg) => arg.Contains(' ') ? $"\"{arg}\"" : arg;
}
