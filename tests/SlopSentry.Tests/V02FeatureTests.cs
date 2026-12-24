using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using SlopSentry.Cli;
using SlopSentry.Reporting;

namespace SlopSentry.Tests;

public class V02FeatureTests
{
    private sealed class OsvStubHandler : HttpMessageHandler
    {
        public int OsvRequests { get; private set; }
        public HttpStatusCode OsvStatus { get; set; } = HttpStatusCode.OK;
        public string OsvBody { get; set; } = "{}";

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            if (url.StartsWith("https://api.osv.dev/", StringComparison.OrdinalIgnoreCase))
            {
                OsvRequests++;
                return Task.FromResult(new HttpResponseMessage(OsvStatus)
                {
                    Content = new StringContent(OsvBody, Encoding.UTF8, "application/json"),
                });
            }

            if (url == "https://registry.npmjs.org/lodash")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {
                          "name": "lodash",
                          "dist-tags": { "latest": "4.17.21" },
                          "time": { "created": "2012-04-23T16:37:11.912Z" },
                          "versions": {
                            "4.17.15": { "name": "lodash", "version": "4.17.15" },
                            "4.17.21": { "name": "lodash", "version": "4.17.21" }
                          }
                        }
                        """, Encoding.UTF8, "application/json"),
                });
            }

            if (url == "https://api.npmjs.org/downloads/point/last-month/lodash")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"downloads": 200000000}""", Encoding.UTF8, "application/json"),
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    [Fact]
    public async Task OsvClient_surfaces_npm_vulnerabilities_and_maps_severity()
    {
        var handler = new OsvStubHandler
        {
            OsvBody = """
                {
                  "vulns": [
                    {
                      "id": "GHSA-p6mc-m468-83gw",
                      "database_specific": { "severity": "HIGH" },
                      "references": [
                        { "type": "ADVISORY", "url": "https://github.com/advisories/GHSA-p6mc-m468-83gw" }
                      ]
                    }
                  ]
                }
                """,
        };

        var analyzer = PackageAnalyzer.CreateMultiEcosystem(new HttpClient(handler), TestHost.Options());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("lodash", "4.17.15", Ecosystem: PackageEcosystem.Npm));

        Assert.Equal(1, handler.OsvRequests);
        Assert.Equal(Severity.Warn, report.Verdict);
        Assert.Contains(report.Findings, f => f.RuleId == Rules.Vulnerable.Id && f.Message.Contains("high") && f.Message.Contains("GHSA-p6mc-m468-83gw"));
        Assert.Equal("lodash@4.17.21", report.Suggestion);
    }

    [Fact]
    public async Task OsvClient_respects_no_osv_flag_and_survives_osv_errors()
    {
        var handler = new OsvStubHandler { OsvStatus = HttpStatusCode.InternalServerError };

        var analyzer = PackageAnalyzer.CreateMultiEcosystem(new HttpClient(handler), TestHost.Options());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("lodash", "4.17.21", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(Severity.Pass, report.Verdict);

        var disabledHandler = new OsvStubHandler();
        var disabledAnalyzer = PackageAnalyzer.CreateMultiEcosystem(
            new HttpClient(disabledHandler),
            TestHost.Options(o => o with { EnableOsvLookup = false }));
        await disabledAnalyzer.AnalyzeAsync(new PackageQuery("lodash", "4.17.21", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(0, disabledHandler.OsvRequests);
    }

    [Fact]
    public async Task InitCommand_creates_and_merges_configs_idempotently()
    {
        var dir = TestHost.TempDirectory();
        try
        {
            // Seed an existing Cursor MCP config to verify merge preserves other servers.
            var cursorDir = Path.Combine(dir, ".cursor");
            Directory.CreateDirectory(cursorDir);
            File.WriteAllText(Path.Combine(cursorDir, "mcp.json"), """{"mcpServers":{"existing":{"command":"foo"}}}""");

            var stdout = new StringWriter();
            var app = new App(TextReader.Null, stdout, new StringWriter());
            var code = await app.RunAsync(["init", "--all", dir]);
            Assert.Equal(ExitCodes.Ok, code);

            // Claude hook
            var claudeJson = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, ".claude", "settings.json")))!;
            Assert.NotNull(claudeJson["hooks"]!["PreToolUse"]);

            // Cursor MCP merged with existing server preserved
            var cursorJson = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, ".cursor", "mcp.json")))!;
            Assert.Equal("foo", cursorJson["mcpServers"]!["existing"]!["command"]!.GetValue<string>());
            Assert.Equal("slopsentry", cursorJson["mcpServers"]!["slopsentry"]!["command"]!.GetValue<string>());

            // VS Code MCP
            var vscodeJson = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, ".vscode", "mcp.json")))!;
            Assert.Equal("stdio", vscodeJson["servers"]!["slopsentry"]!["type"]!.GetValue<string>());

            // GitHub Action workflow
            var workflow = File.ReadAllText(Path.Combine(dir, ".github", "workflows", "slopsentry.yml"));
            Assert.Contains("Anilduz/SlopSentry@v0.2.0", workflow);
            Assert.Contains("comment-on-pr: true", workflow);

            // Second run is idempotent (no duplicate hook entries).
            var stdout2 = new StringWriter();
            var app2 = new App(TextReader.Null, stdout2, new StringWriter());
            Assert.Equal(ExitCodes.Ok, await app2.RunAsync(["init", "--all", dir]));
            var claudeJson2 = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, ".claude", "settings.json")))!;
            Assert.Single(claudeJson2["hooks"]!["PreToolUse"]!.AsArray());
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Reporter_markdown_renders_pr_summary_table()
    {
        var reports = new List<PackageReport>
        {
            new(new PackageQuery("expresss", Location: new SourceLocation("package.json", 5), Ecosystem: PackageEcosystem.Npm),
                Severity.Block,
                [new Finding(Rules.NotFound.Id, Severity.Block, "'expresss' does not exist on npmjs.org.", "express")],
                null),
            new(new PackageQuery("requests", "2.32.3", Ecosystem: PackageEcosystem.PyPi),
                Severity.Pass,
                [],
                new PackageFacts { Id = "requests", Exists = true, ResolvedVersion = "2.32.3" }),
        };

        var md = Reporter.Markdown(reports);
        Assert.Contains("### 🛑 SlopSentry Package Audit", md);
        Assert.Contains("**2** package(s) checked: **1** blocked, **0** warning(s).", md);
        Assert.Contains("| 🛑 `BLOCK` | `npm` | `expresss`<br/><sub>`package.json:5`</sub>", md);
        Assert.Contains("| `express` |", md);
        Assert.Contains("| ✅ `OK` | `pypi` | `requests@2.32.3` | Verified | — |", md);
    }
}
