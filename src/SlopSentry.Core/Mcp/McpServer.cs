using System.Text.Json;
using System.Text.Json.Nodes;
using SlopSentry.Hooks;
using SlopSentry.Manifests;
using SlopSentry.Reporting;

namespace SlopSentry.Mcp;

/// <summary>
/// Zero-dependency Model Context Protocol (MCP) server over stdio (newline-delimited JSON-RPC 2.0).
/// Exposes <c>vet_packages</c>, <c>vet_command</c>, and <c>scan_manifests</c> so Claude Desktop, Cursor,
/// GitHub Copilot, Windsurf, and other MCP clients can verify NuGet, npm, and PyPI packages before installing them.
/// </summary>
public sealed class McpServer(
    Func<IReadOnlyList<PackageQuery>, CancellationToken, Task<IReadOnlyList<PackageReport>>> analyze,
    string workingDirectory)
{
    private static readonly JsonSerializerOptions CompactJson = new()
    {
        WriteIndented = false,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public async Task RunAsync(TextReader input, TextWriter output, CancellationToken ct = default)
    {
        while (!ct.IsCancellationRequested)
        {
            var line = await input.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var response = await HandleMessageAsync(line, ct).ConfigureAwait(false);
            if (response is not null)
            {
                await output.WriteLineAsync(response.ToJsonString(CompactJson)).ConfigureAwait(false);
                await output.FlushAsync(ct).ConfigureAwait(false);
            }
        }
    }

    internal async Task<JsonObject?> HandleMessageAsync(string json, CancellationToken ct = default)
    {
        JsonObject? request;
        try
        {
            request = JsonNode.Parse(json) as JsonObject;
        }
        catch (JsonException ex)
        {
            return ErrorResponse(null, -32700, $"Parse error: {ex.Message}");
        }

        if (request is null)
        {
            return ErrorResponse(null, -32600, "Invalid Request: expected JSON object.");
        }

        var id = request["id"]?.DeepClone();
        var method = request["method"]?.GetValue<string>();
        var @params = request["params"] as JsonObject;

        // Notifications have no "id" and must not receive a response.
        if (id is null)
        {
            return null;
        }

        if (string.IsNullOrEmpty(method))
        {
            return ErrorResponse(id, -32600, "Invalid Request: missing method.");
        }

        try
        {
            return method switch
            {
                "initialize" => OkResponse(id, HandleInitialize(@params)),
                "ping" => OkResponse(id, new JsonObject()),
                "tools/list" => OkResponse(id, HandleToolsList()),
                "tools/call" => OkResponse(id, await HandleToolsCallAsync(@params, ct).ConfigureAwait(false)),
                _ => ErrorResponse(id, -32601, $"Method not found: {method}"),
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ErrorResponse(id, -32603, ex.Message);
        }
    }

    private static JsonObject HandleInitialize(JsonObject? @params)
    {
        var clientVersion = @params?["protocolVersion"]?.GetValue<string>();
        var version = typeof(McpServer).Assembly.GetName().Version?.ToString(3) ?? "0.1.0";
        return new JsonObject
        {
            ["protocolVersion"] = string.IsNullOrWhiteSpace(clientVersion) ? "2025-03-26" : clientVersion,
            ["capabilities"] = new JsonObject
            {
                ["tools"] = new JsonObject(),
            },
            ["serverInfo"] = new JsonObject
            {
                ["name"] = "slopsentry",
                ["version"] = version,
            },
            ["instructions"] = "Call vet_packages or vet_command before installing any NuGet, npm, or PyPI package to catch hallucinated names (slopsquatting), typosquats, brand-new packages, deprecations, and known vulnerabilities.",
        };
    }

    private static JsonObject HandleToolsList() => new()
    {
        ["tools"] = new JsonArray(
            new JsonObject
            {
                ["name"] = "vet_packages",
                ["description"] = "Vet one or more NuGet, npm, or PyPI packages for slopsquatting, typosquats, homoglyphs, brand-new publish dates, low downloads, deprecation, and known vulnerabilities before installing them.",
                ["inputSchema"] = new JsonObject
                {
                    ["type"] = "object",
                    ["properties"] = new JsonObject
                    {
                        ["packages"] = new JsonObject
                        {
                            ["type"] = "array",
                            ["description"] = "List of packages to vet.",
                            ["items"] = new JsonObject
                            {
                                ["type"] = "object",
                                ["properties"] = new JsonObject
                                {
                                    ["id"] = new JsonObject { ["type"] = "string", ["description"] = "Package name/id (e.g. 'Newtonsoft.Json', 'lodash', '@types/node', 'requests')." },
                                    ["version"] = new JsonObject { ["type"] = "string", ["description"] = "Optional exact version to verify." },
                                    ["ecosystem"] = new JsonObject
                                    {
                                        ["type"] = "string",
                                        ["enum"] = new JsonArray("nuget", "npm", "pypi"),
                                        ["description"] = "Package registry ecosystem (default: nuget).",
                                    },
                                },
                                ["required"] = new JsonArray("id"),
                            },
                        },
                    },
                    ["required"] = new JsonArray("packages"),
                },
                ["annotations"] = new JsonObject
                {
                    ["readOnlyHint"] = true,
                    ["idempotentHint"] = true,
                },
            },
            new JsonObject
            {
                ["name"] = "vet_command",
                ["description"] = "Parse and vet any package-install shell command (dotnet add package, npm/pnpm/yarn/bun install/add, npx, pip/uv/poetry/pipx install/add) without running it.",
                ["inputSchema"] = new JsonObject
                {
                    ["type"] = "object",
                    ["properties"] = new JsonObject
                    {
                        ["command"] = new JsonObject { ["type"] = "string", ["description"] = "Shell command line to inspect (e.g. 'npm install expresss && pip install reqeusts')." },
                    },
                    ["required"] = new JsonArray("command"),
                },
                ["annotations"] = new JsonObject
                {
                    ["readOnlyHint"] = true,
                    ["idempotentHint"] = true,
                },
            },
            new JsonObject
            {
                ["name"] = "scan_manifests",
                ["description"] = "Scan a directory or manifest file (.csproj, Directory.Packages.props, packages.config, package.json, requirements.txt, pyproject.toml) and vet all referenced packages.",
                ["inputSchema"] = new JsonObject
                {
                    ["type"] = "object",
                    ["properties"] = new JsonObject
                    {
                        ["path"] = new JsonObject { ["type"] = "string", ["description"] = "Directory or manifest file path to scan (default: current working directory)." },
                        ["changedOnly"] = new JsonObject { ["type"] = "boolean", ["description"] = "If true, only vet packages not present in baseRef." },
                        ["baseRef"] = new JsonObject { ["type"] = "string", ["description"] = "Git ref to diff against when changedOnly is true (default: HEAD)." },
                    },
                },
                ["annotations"] = new JsonObject
                {
                    ["readOnlyHint"] = true,
                    ["idempotentHint"] = true,
                },
            }),
    };

    private async Task<JsonObject> HandleToolsCallAsync(JsonObject? @params, CancellationToken ct)
    {
        var name = @params?["name"]?.GetValue<string>();
        var args = @params?["arguments"] as JsonObject ?? new JsonObject();

        return name switch
        {
            "vet_packages" => await CallVetPackagesAsync(args, ct).ConfigureAwait(false),
            "vet_command" => await CallVetCommandAsync(args, ct).ConfigureAwait(false),
            "scan_manifests" => await CallScanManifestsAsync(args, ct).ConfigureAwait(false),
            _ => ToolResult($"Unknown tool '{name}'.", isError: true),
        };
    }

    private async Task<JsonObject> CallVetPackagesAsync(JsonObject args, CancellationToken ct)
    {
        if (args["packages"] is not JsonArray arr || arr.Count == 0)
        {
            return ToolResult("'packages' must be a non-empty array of { id, version?, ecosystem? }.", isError: true);
        }

        var queries = new List<PackageQuery>();
        foreach (var item in arr)
        {
            if (item is not JsonObject obj || obj["id"]?.GetValue<string>() is not { Length: > 0 } id)
            {
                return ToolResult("Each entry in 'packages' must be an object with a non-empty 'id'.", isError: true);
            }
            var version = obj["version"]?.GetValue<string>();
            var ecoRaw = obj["ecosystem"]?.GetValue<string>();
            var eco = PackageEcosystem.NuGet;
            if (!string.IsNullOrWhiteSpace(ecoRaw) && !PackageEcosystemExtensions.TryParse(ecoRaw, out eco))
            {
                return ToolResult($"Unsupported ecosystem '{ecoRaw}'. Use nuget, npm, or pypi.", isError: true);
            }
            queries.Add(new PackageQuery(id.Trim(), string.IsNullOrWhiteSpace(version) ? null : version.Trim(), Ecosystem: eco));
        }

        var reports = await analyze(queries, ct).ConfigureAwait(false);
        return ToolResult(Reporter.Text(reports), isError: false);
    }

    private async Task<JsonObject> CallVetCommandAsync(JsonObject args, CancellationToken ct)
    {
        var command = args["command"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(command))
        {
            return ToolResult("'command' must be a non-empty string.", isError: true);
        }

        var intents = CommandParser.Parse(command);
        if (intents.Count == 0)
        {
            return ToolResult("No package install commands detected.", isError: false);
        }

        var queries = intents.Select(i => new PackageQuery(i.Id, i.Version, new SourceLocation(i.Via), i.Ecosystem)).ToList();
        var reports = await analyze(queries, ct).ConfigureAwait(false);
        return ToolResult(Reporter.Text(reports), isError: false);
    }

    private async Task<JsonObject> CallScanManifestsAsync(JsonObject args, CancellationToken ct)
    {
        var rawPath = args["path"]?.GetValue<string>();
        var target = string.IsNullOrWhiteSpace(rawPath)
            ? workingDirectory
            : Path.IsPathRooted(rawPath) ? rawPath : Path.GetFullPath(Path.Combine(workingDirectory, rawPath));

        if (!Directory.Exists(target) && !File.Exists(target))
        {
            return ToolResult($"Path not found: {target}", isError: true);
        }

        var refs = ManifestScanner.Scan(target);
        if (args["changedOnly"]?.GetValue<bool>() == true)
        {
            var baseRef = args["baseRef"]?.GetValue<string>();
            refs = ManifestScanner.OnlyNew(refs, target, string.IsNullOrWhiteSpace(baseRef) ? "HEAD" : baseRef);
        }

        if (refs.Count == 0)
        {
            return ToolResult("No package references found.", isError: false);
        }

        var queries = refs.Select(r => r.ToQuery()).ToList();
        var reports = await analyze(queries, ct).ConfigureAwait(false);
        return ToolResult(Reporter.Text(reports), isError: false);
    }

    private static JsonObject ToolResult(string text, bool isError) => new()
    {
        ["content"] = new JsonArray(new JsonObject
        {
            ["type"] = "text",
            ["text"] = text,
        }),
        ["isError"] = isError,
    };

    private static JsonObject OkResponse(JsonNode id, JsonObject result) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id,
        ["result"] = result,
    };

    private static JsonObject ErrorResponse(JsonNode? id, int code, string message) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id,
        ["error"] = new JsonObject
        {
            ["code"] = code,
            ["message"] = message,
        },
    };
}
