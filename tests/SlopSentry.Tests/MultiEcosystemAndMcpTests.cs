using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using SlopSentry.Cli;
using SlopSentry.Hooks;
using SlopSentry.Manifests;
using SlopSentry.Mcp;

namespace SlopSentry.Tests;

public class MultiEcosystemAndMcpTests
{
    /// <summary>Serves canned JSON responses for npmjs.org and pypi.org alongside existing NuGet fixtures.</summary>
    private sealed class PolyglotHandler : HttpMessageHandler
    {
        private readonly Dictionary<string, (HttpStatusCode Status, string Body)> _routes = new(StringComparer.OrdinalIgnoreCase);

        public PolyglotHandler WithJson(string url, string json, HttpStatusCode status = HttpStatusCode.OK)
        {
            _routes[url] = (status, json);
            return this;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            if (_routes.TryGetValue(url, out var hit))
            {
                return Task.FromResult(new HttpResponseMessage(hit.Status)
                {
                    Content = new StringContent(hit.Body, Encoding.UTF8, "application/json"),
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private static PolyglotHandler CreatePolyglotHandler()
    {
        var handler = new PolyglotHandler();

        // Established npm packages
        handler.WithJson(
            "https://registry.npmjs.org/lodash",
            """
            {
              "name": "lodash",
              "dist-tags": { "latest": "4.17.21" },
              "time": { "created": "2012-04-23T16:37:11.912Z", "4.17.21": "2021-02-20T15:42:16.891Z" },
              "versions": { "4.17.21": { "name": "lodash", "version": "4.17.21" } },
              "maintainers": [{ "name": "jdalton" }]
            }
            """);
        handler.WithJson("https://api.npmjs.org/downloads/point/last-month/lodash", """{"downloads": 200000000}""");

        // Scoped npm package
        handler.WithJson(
            "https://registry.npmjs.org/@types%2Fnode",
            """
            {
              "name": "@types/node",
              "dist-tags": { "latest": "22.0.0" },
              "time": { "created": "2016-07-07T00:00:00.000Z", "20.0.0": "2023-05-01T00:00:00.000Z", "22.0.0": "2024-05-01T00:00:00.000Z" },
              "versions": {
                "20.0.0": { "name": "@types/node", "version": "20.0.0" },
                "22.0.0": { "name": "@types/node", "version": "22.0.0" }
              },
              "maintainers": [{ "name": "types" }]
            }
            """);
        handler.WithJson("https://api.npmjs.org/downloads/point/last-month/@types%2Fnode", """{"downloads": 90000000}""");

        // Deprecated npm package
        handler.WithJson(
            "https://registry.npmjs.org/old-helper",
            """
            {
              "name": "old-helper",
              "dist-tags": { "latest": "1.0.0" },
              "time": { "created": "2018-01-01T00:00:00.000Z" },
              "versions": { "1.0.0": { "name": "old-helper", "version": "1.0.0", "deprecated": "Use modern-helper instead." } }
            }
            """);
        handler.WithJson("https://api.npmjs.org/downloads/point/last-month/old-helper", """{"downloads": 50000}""");

        // Brand-new npm package (published 1 day before TestHost.Today = 2026-12-01)
        handler.WithJson(
            "https://registry.npmjs.org/brand-new-js",
            """
            {
              "name": "brand-new-js",
              "dist-tags": { "latest": "0.0.1" },
              "time": { "created": "2026-11-30T12:00:00.000Z" },
              "versions": { "0.0.1": { "name": "brand-new-js", "version": "0.0.1" } }
            }
            """);
        handler.WithJson("https://api.npmjs.org/downloads/point/last-month/brand-new-js", """{"downloads": 12}""");

        // Established PyPI package
        handler.WithJson(
            "https://pypi.org/pypi/requests/json",
            """
            {
              "info": { "name": "requests", "version": "2.32.3", "author": "Kenneth Reitz" },
              "releases": {
                "2.31.0": [{ "upload_time_iso_8601": "2023-05-22T15:00:00Z", "yanked": false }],
                "2.32.3": [{ "upload_time_iso_8601": "2024-05-29T15:00:00Z", "yanked": false }]
              },
              "vulnerabilities": []
            }
            """);

        // PyPI package with PEP 503 underscore/hyphen equivalence
        handler.WithJson(
            "https://pypi.org/pypi/scikit-learn/json",
            """
            {
              "info": { "name": "scikit-learn", "version": "1.6.0", "author": "scikit-learn devs" },
              "releases": {
                "1.6.0": [{ "upload_time_iso_8601": "2020-01-01T00:00:00Z", "yanked": false }]
              },
              "vulnerabilities": []
            }
            """);

        // Yanked + vulnerable PyPI package
        handler.WithJson(
            "https://pypi.org/pypi/sketchy-py/json",
            """
            {
              "info": { "name": "sketchy-py", "version": "1.0.1", "author": "someone" },
              "releases": {
                "1.0.0": [{ "upload_time_iso_8601": "2022-01-01T00:00:00Z", "yanked": true }],
                "1.0.1": [{ "upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": false }]
              },
              "vulnerabilities": [
                { "id": "GHSA-xxxx-yyyy-zzzz", "link": "https://osv.dev/GHSA-xxxx-yyyy-zzzz" }
              ]
            }
            """);

        // Brand-new PyPI package
        handler.WithJson(
            "https://pypi.org/pypi/fresh-py-pkg/json",
            """
            {
              "info": { "name": "fresh-py-pkg", "version": "0.1.0", "author": "newbie" },
              "releases": {
                "0.1.0": [{ "upload_time_iso_8601": "2026-11-30T10:00:00Z", "yanked": false }]
              },
              "vulnerabilities": []
            }
            """);

        return handler;
    }

    private static PackageAnalyzer CreateAnalyzer(HttpMessageHandler handler) =>
        PackageAnalyzer.CreateMultiEcosystem(new HttpClient(handler), TestHost.Options());

    // ---- npm analyzer tests ---------------------------------------------------------------------------

    [Fact]
    public async Task Npm_established_package_passes()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("lodash", "4.17.21", Ecosystem: PackageEcosystem.Npm));

        Assert.Equal(Severity.Pass, report.Verdict);
        Assert.Equal(200_000_000, report.Facts?.TotalDownloads);
    }

    [Fact]
    public async Task Npm_hallucinated_typo_blocks_with_suggestion()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("expresss", Ecosystem: PackageEcosystem.Npm));

        Assert.Equal(Severity.Block, report.Verdict);
        Assert.Contains(report.Findings, f => f.RuleId == Rules.NotFound.Id && f.Message.Contains("npmjs.org"));
        Assert.Equal("express", report.Suggestion);
    }

    [Fact]
    public async Task Npm_scoped_package_and_missing_version_are_checked()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());

        var ok = await analyzer.AnalyzeAsync(new PackageQuery("@types/node", "20.0.0", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(Severity.Pass, ok.Verdict);

        var missing = await analyzer.AnalyzeAsync(new PackageQuery("@types/node", "99.0.0", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(Severity.Block, missing.Verdict);
        Assert.Contains(missing.Findings, f => f.RuleId == Rules.VersionNotFound.Id);
    }

    [Fact]
    public async Task Npm_scope_typo_suggests_real_scoped_package()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("@tyeps/node", Ecosystem: PackageEcosystem.Npm));

        Assert.Equal(Severity.Block, report.Verdict);
        Assert.Equal("@types/node", report.Suggestion);
    }

    [Fact]
    public async Task Npm_deprecated_and_brand_new_packages_are_flagged()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());

        var dep = await analyzer.AnalyzeAsync(new PackageQuery("old-helper", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(Severity.Warn, dep.Verdict);
        Assert.Contains(dep.Findings, f => f.RuleId == Rules.Deprecated.Id);

        var fresh = await analyzer.AnalyzeAsync(new PackageQuery("brand-new-js", Ecosystem: PackageEcosystem.Npm));
        Assert.Equal(Severity.Block, fresh.Verdict);
        Assert.Contains(fresh.Findings, f => f.RuleId == Rules.NewPackage.Id && f.Severity == Severity.Block);
    }

    [Fact]
    public async Task Npm_homoglyph_is_blocked_offline()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        // Cyrillic 'о' (U+043E) in "lоdash"
        var report = await analyzer.AnalyzeAsync(new PackageQuery("l\u043Edash", Ecosystem: PackageEcosystem.Npm));

        Assert.Equal(Severity.Block, report.Verdict);
        Assert.Contains(report.Findings, f => f.RuleId == Rules.InvalidId.Id);
        Assert.Equal("lodash", report.Suggestion);
    }

    // ---- PyPI analyzer tests --------------------------------------------------------------------------

    [Fact]
    public async Task PyPi_established_and_pep503_normalized_packages_pass()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());

        var req = await analyzer.AnalyzeAsync(new PackageQuery("requests", "2.32.3", Ecosystem: PackageEcosystem.PyPi));
        Assert.Equal(Severity.Pass, req.Verdict);

        // scikit_learn normalizes to scikit-learn per PEP 503 and should not be flagged as a lookalike.
        var skl = await analyzer.AnalyzeAsync(new PackageQuery("scikit_learn", Ecosystem: PackageEcosystem.PyPi));
        Assert.Equal(Severity.Pass, skl.Verdict);
    }

    [Fact]
    public async Task PyPi_hallucinated_typo_blocks_with_suggestion()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var report = await analyzer.AnalyzeAsync(new PackageQuery("reqeusts", Ecosystem: PackageEcosystem.PyPi));

        Assert.Equal(Severity.Block, report.Verdict);
        Assert.Contains(report.Findings, f => f.RuleId == Rules.NotFound.Id && f.Message.Contains("pypi.org"));
        Assert.Equal("requests", report.Suggestion);
    }

    [Fact]
    public async Task PyPi_yanked_vulnerable_brand_new_and_missing_version_are_flagged()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());

        var yanked = await analyzer.AnalyzeAsync(new PackageQuery("sketchy-py", "1.0.0", Ecosystem: PackageEcosystem.PyPi));
        Assert.Equal(Severity.Warn, yanked.Verdict);
        Assert.Contains(yanked.Findings, f => f.RuleId == Rules.Unlisted.Id);
        Assert.Contains(yanked.Findings, f => f.RuleId == Rules.Vulnerable.Id);

        var fresh = await analyzer.AnalyzeAsync(new PackageQuery("fresh-py-pkg", Ecosystem: PackageEcosystem.PyPi));
        Assert.Equal(Severity.Block, fresh.Verdict);
        Assert.Contains(fresh.Findings, f => f.RuleId == Rules.NewPackage.Id);

        var missing = await analyzer.AnalyzeAsync(new PackageQuery("requests", "99.0.0", Ecosystem: PackageEcosystem.PyPi));
        Assert.Equal(Severity.Block, missing.Verdict);
        Assert.Contains(missing.Findings, f => f.RuleId == Rules.VersionNotFound.Id);
    }

    // ---- CommandParser tests (npm + PyPI) -------------------------------------------------------------

    [Fact]
    public void CommandParser_recognizes_npm_pnpm_yarn_bun_and_npx()
    {
        var intents = CommandParser.Parse(
            "npm install lodash @types/node@20.0.0 --save-dev ./local-pkg && pnpm add expresss && yarn add axios@1.7.0 && npx -y create-next-app my-app");

        Assert.Collection(
            intents,
            i => { Assert.Equal("lodash", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.Npm, i.Ecosystem); },
            i => { Assert.Equal("@types/node", i.Id); Assert.Equal("20.0.0", i.Version); Assert.Equal(PackageEcosystem.Npm, i.Ecosystem); },
            i => { Assert.Equal("expresss", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.Npm, i.Ecosystem); },
            i => { Assert.Equal("axios", i.Id); Assert.Equal("1.7.0", i.Version); Assert.Equal(PackageEcosystem.Npm, i.Ecosystem); },
            i => { Assert.Equal("create-next-app", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.Npm, i.Ecosystem); });
    }

    [Fact]
    public void CommandParser_recognizes_pip_python_uv_uvx_poetry_and_pipx()
    {
        var intents = CommandParser.Parse(
            "pip install requests==2.32.3 fastapi[standard]>=0.115.0 -e . && python3 -m pip install -r requirements.txt reqeusts && uv add pydantic && uvx ruff check . && poetry add httpx");

        Assert.Collection(
            intents,
            i => { Assert.Equal("requests", i.Id); Assert.Equal("2.32.3", i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); },
            i => { Assert.Equal("fastapi", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); },
            i => { Assert.Equal("reqeusts", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); },
            i => { Assert.Equal("pydantic", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); },
            i => { Assert.Equal("ruff", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); },
            i => { Assert.Equal("httpx", i.Id); Assert.Null(i.Version); Assert.Equal(PackageEcosystem.PyPi, i.Ecosystem); });
    }

    // ---- ManifestReader & Scanner tests ---------------------------------------------------------------

    [Fact]
    public void ManifestReader_parses_package_json_requirements_txt_and_pyproject_toml()
    {
        const string pkgJson = """
            {
              "name": "demo-web",
              "version": "1.0.0",
              "dependencies": {
                "lodash": "4.17.21",
                "expresss": "^4.19.0",
                "local-lib": "workspace:*"
              },
              "devDependencies": {
                "@types/node": "20.0.0"
              }
            }
            """;
        var npmRefs = ManifestReader.Parse(pkgJson, "package.json");
        Assert.Collection(
            npmRefs,
            r => { Assert.Equal("lodash", r.Id); Assert.Equal("4.17.21", r.Version); Assert.Equal(PackageEcosystem.Npm, r.Ecosystem); Assert.Equal(5, r.Line); },
            r => { Assert.Equal("expresss", r.Id); Assert.Null(r.Version); Assert.Equal(PackageEcosystem.Npm, r.Ecosystem); Assert.Equal(6, r.Line); },
            r => { Assert.Equal("@types/node", r.Id); Assert.Equal("20.0.0", r.Version); Assert.Equal(PackageEcosystem.Npm, r.Ecosystem); Assert.Equal(10, r.Line); });

        const string reqTxt = """
            # core deps
            -r base.txt
            -e .
            requests==2.32.3
            fastapi[standard]>=0.115.0 # web api
            reqeusts
            """;
        var pyRefs = ManifestReader.Parse(reqTxt, "requirements.txt");
        Assert.Collection(
            pyRefs,
            r => { Assert.Equal("requests", r.Id); Assert.Equal("2.32.3", r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); Assert.Equal(4, r.Line); },
            r => { Assert.Equal("fastapi", r.Id); Assert.Null(r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); Assert.Equal(5, r.Line); },
            r => { Assert.Equal("reqeusts", r.Id); Assert.Null(r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); Assert.Equal(6, r.Line); });

        const string pyproject = """
            [project]
            name = "my-app"
            dependencies = [
              "requests==2.32.3",
              "pydantic>=2.0"
            ]

            [tool.poetry.dependencies]
            python = "^3.12"
            httpx = "0.27.2"
            """;
        var tomlRefs = ManifestReader.Parse(pyproject, "pyproject.toml");
        Assert.Collection(
            tomlRefs,
            r => { Assert.Equal("requests", r.Id); Assert.Equal("2.32.3", r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); },
            r => { Assert.Equal("pydantic", r.Id); Assert.Null(r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); },
            r => { Assert.Equal("httpx", r.Id); Assert.Equal("0.27.2", r.Version); Assert.Equal(PackageEcosystem.PyPi, r.Ecosystem); });
    }

    // ---- HookHandler & CLI tests ----------------------------------------------------------------------

    [Fact]
    public async Task HookHandler_blocks_hallucinated_npm_and_pypi_installs()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var hook = new HookHandler((q, ct) => analyzer.AnalyzeManyAsync(q, ct));

        var npmInput = """{"tool_name":"Bash","tool_input":{"command":"npm install expresss"}}""";
        var npmResult = await hook.HandleAsync(npmInput);
        Assert.Equal(0, npmResult.ExitCode);
        Assert.NotNull(npmResult.Stdout);
        var npmNode = JsonNode.Parse(npmResult.Stdout)!;
        Assert.Equal("deny", npmNode["hookSpecificOutput"]!["permissionDecision"]!.GetValue<string>());
        Assert.Contains("npmjs.org", npmNode["hookSpecificOutput"]!["permissionDecisionReason"]!.GetValue<string>());
        Assert.Contains("express", npmNode["hookSpecificOutput"]!["permissionDecisionReason"]!.GetValue<string>());

        var pyInput = """{"tool_name":"Write","tool_input":{"file_path":"requirements.txt","content":"reqeusts==1.0.0\n"}}""";
        var pyResult = await hook.HandleAsync(pyInput);
        Assert.NotNull(pyResult.Stdout);
        var pyNode = JsonNode.Parse(pyResult.Stdout)!;
        Assert.Equal("deny", pyNode["hookSpecificOutput"]!["permissionDecision"]!.GetValue<string>());
        Assert.Contains("pypi.org", pyNode["hookSpecificOutput"]!["permissionDecisionReason"]!.GetValue<string>());
    }

    [Fact]
    public async Task Cli_check_supports_ecosystem_flag_and_inline_prefixes()
    {
        var handler = CreatePolyglotHandler();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var app = new App(TextReader.Null, stdout, stderr, handler, new FixedClock(TestHost.Today));

        var okCode = await app.RunAsync(["check", "--no-cache", "npm:lodash@4.17.21", "pypi:requests==2.32.3"]);
        Assert.Equal(ExitCodes.Ok, okCode);
        Assert.Contains("OK    npm:lodash@4.17.21", stdout.ToString());
        Assert.Contains("OK    pypi:requests@2.32.3", stdout.ToString());

        var blockedOut = new StringWriter();
        var app2 = new App(TextReader.Null, blockedOut, new StringWriter(), handler, new FixedClock(TestHost.Today));
        var blockCode = await app2.RunAsync(["check", "--no-cache", "--ecosystem", "npm", "expresss"]);
        Assert.Equal(ExitCodes.Blocked, blockCode);
        Assert.Contains("did you mean: express", blockedOut.ToString());
    }

    // ---- MCP Server tests -----------------------------------------------------------------------------

    [Fact]
    public async Task McpServer_handles_initialize_tools_list_and_all_three_tools()
    {
        var analyzer = CreateAnalyzer(CreatePolyglotHandler());
        var dir = TestHost.TempDirectory();
        try
        {
            File.WriteAllText(Path.Combine(dir, "package.json"), """{"dependencies":{"lodash":"4.17.21","expresss":"^4.0.0"}}""");
            File.WriteAllText(Path.Combine(dir, "requirements.txt"), "requests==2.32.3\nreqeusts\n");

            var inputLines = string.Join('\n',
                """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}""",
                """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
                """{"jsonrpc":"2.0","id":2,"method":"ping"}""",
                """{"jsonrpc":"2.0","id":3,"method":"tools/list"}""",
                """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vet_packages","arguments":{"packages":[{"id":"lodash","ecosystem":"npm"},{"id":"reqeusts","ecosystem":"pypi"}]}}}""",
                """{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vet_command","arguments":{"command":"npm install expresss && pip install requests==2.32.3"}}}""",
                """{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scan_manifests","arguments":{"path":"."}}}""",
                """{"jsonrpc":"2.0","id":7,"method":"unknown/method"}""") + "\n";

            var output = new StringWriter();
            var server = new McpServer((q, ct) => analyzer.AnalyzeManyAsync(q, ct), dir);
            await server.RunAsync(new StringReader(inputLines), output);

            var responses = output.ToString()
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(line => JsonNode.Parse(line)!.AsObject())
                .ToList();

            // Notification produces no response -> 7 responses for ids 1..7.
            Assert.Equal(7, responses.Count);

            // 1: initialize
            Assert.Equal("slopsentry", responses[0]["result"]!["serverInfo"]!["name"]!.GetValue<string>());

            // 3: tools/list
            var toolNames = responses[2]["result"]!["tools"]!.AsArray()
                .Select(t => t!["name"]!.GetValue<string>())
                .ToList();
            Assert.Equal(["vet_packages", "vet_command", "scan_manifests"], toolNames);

            // 4: vet_packages
            var vetPkgText = responses[3]["result"]!["content"]![0]!["text"]!.GetValue<string>();
            Assert.False(responses[3]["result"]!["isError"]!.GetValue<bool>());
            Assert.Contains("OK    npm:lodash", vetPkgText);
            Assert.Contains("BLOCK pypi:reqeusts", vetPkgText);
            Assert.Contains("did you mean: requests", vetPkgText);

            // 5: vet_command
            var vetCmdText = responses[4]["result"]!["content"]![0]!["text"]!.GetValue<string>();
            Assert.Contains("BLOCK npm:expresss", vetCmdText);
            Assert.Contains("OK    pypi:requests@2.32.3", vetCmdText);

            // 6: scan_manifests
            var scanText = responses[5]["result"]!["content"]![0]!["text"]!.GetValue<string>();
            Assert.Contains("BLOCK npm:expresss", scanText);
            Assert.Contains("BLOCK pypi:reqeusts", scanText);

            // 7: unknown method
            Assert.Equal(-32601, responses[6]["error"]!["code"]!.GetValue<int>());
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
