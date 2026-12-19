using System.Text.Json.Nodes;
using SlopSentry.Cli;
using SlopSentry.NuGet;
using SlopSentry.Reporting;

namespace SlopSentry.Tests;

public class ReporterTests
{
    private static async Task<IReadOnlyList<PackageReport>> SampleAsync()
    {
        var (analyzer, _) = TestHost.Analyzer();
        return await analyzer.AnalyzeManyAsync([
            new PackageQuery("Newtonsoft.Json", null, new SourceLocation("/repo/src/App/App.csproj", 7)),
            new PackageQuery("Newtonsoft.Jsonn", "13.0.3", new SourceLocation("/repo/src/App/App.csproj", 8)),
            new PackageQuery("Contoso.YoungPkg"),
        ]);
    }

    [Fact]
    public async Task Sarif_is_2_1_0_with_rules_levels_and_relative_locations()
    {
        var sarif = JsonNode.Parse(Reporter.Sarif(await SampleAsync(), "/repo"))!;

        Assert.Equal("2.1.0", sarif["version"]!.GetValue<string>());
        var run = sarif["runs"]![0]!;
        Assert.Equal("SlopSentry", run["tool"]!["driver"]!["name"]!.GetValue<string>());
        Assert.Equal(Rules.All.Count, run["tool"]!["driver"]!["rules"]!.AsArray().Count);

        var results = run["results"]!.AsArray();
        var notFound = results.Single(r => r!["ruleId"]!.GetValue<string>() == Rules.NotFound.Id)!;
        Assert.Equal("error", notFound["level"]!.GetValue<string>());
        Assert.Contains("Did you mean 'Newtonsoft.Json'?", notFound["message"]!["text"]!.GetValue<string>());
        var location = notFound["locations"]![0]!["physicalLocation"]!;
        Assert.Equal("src/App/App.csproj", location["artifactLocation"]!["uri"]!.GetValue<string>());
        Assert.Equal(8, location["region"]!["startLine"]!.GetValue<int>());

        var young = results.Single(r => r!["ruleId"]!.GetValue<string>() == Rules.NewPackage.Id)!;
        Assert.Equal("warning", young["level"]!.GetValue<string>());
        Assert.Null(young["locations"]); // no file for a plain `check`
        Assert.Equal(Rules.All.ToList().FindIndex(r => r.Id == Rules.NewPackage.Id), young["ruleIndex"]!.GetValue<int>());
    }

    [Fact]
    public async Task Json_report_has_verdict_facts_and_findings()
    {
        var json = JsonNode.Parse(Reporter.Json(await SampleAsync()))!;

        Assert.Equal("block", json["verdict"]!.GetValue<string>());
        var packages = json["packages"]!.AsArray();
        Assert.Equal(3, packages.Count);
        Assert.Equal("pass", packages[0]!["verdict"]!.GetValue<string>());
        Assert.True(packages[0]!["facts"]!["verified"]!.GetValue<bool>());
        Assert.Equal("Newtonsoft.Json", packages[1]!["suggestion"]!.GetValue<string>());
        Assert.False(packages[1]!["facts"]!["exists"]!.GetValue<bool>());
    }

    [Fact]
    public async Task MsBuild_format_uses_canonical_error_and_warning_lines()
    {
        var reports = await SampleAsync();
        var text = Reporter.MsBuild(reports);
        var never = Reporter.MsBuild(reports, (Severity)int.MaxValue);
        var strict = Reporter.MsBuild(reports, Severity.Warn);

        Assert.Contains("/repo/src/App/App.csproj(8): error SLOP001:", text);
        Assert.Contains("SlopSentry: warning SLOP020:", text);
        Assert.DoesNotContain(": error ", never);
        Assert.Contains("SlopSentry: error SLOP020:", strict);
    }
}

public class CacheTests
{
    [Fact]
    public async Task Responses_are_served_from_disk_until_the_ttl_expires()
    {
        var clock = new FixedClock(TestHost.Today);
        var cache = new DiskResponseCache(TestHost.TempDirectory(), TimeSpan.FromHours(12), clock);
        var options = TestHost.Options(o => o with { Clock = clock });

        var first = TestHost.Analyzer(options, cache: cache);
        await first.Analyzer.AnalyzeAsync(new PackageQuery("Contoso.Tiny"));
        Assert.NotEmpty(first.Handler.Requests);

        var second = TestHost.Analyzer(options, cache: cache);
        var report = await second.Analyzer.AnalyzeAsync(new PackageQuery("Contoso.Tiny"));
        Assert.Empty(second.Handler.Requests);
        Assert.Equal(50, report.Facts!.TotalDownloads);

        clock.Now = clock.Now.AddHours(13);
        var third = TestHost.Analyzer(options, cache: cache);
        await third.Analyzer.AnalyzeAsync(new PackageQuery("Contoso.Tiny"));
        Assert.NotEmpty(third.Handler.Requests);
    }

    [Fact]
    public async Task Not_found_answers_are_cached_too()
    {
        var cache = new DiskResponseCache(TestHost.TempDirectory(), TimeSpan.FromHours(1), new FixedClock(TestHost.Today));
        await TestHost.Analyzer(cache: cache).Analyzer.AnalyzeAsync(new PackageQuery("Does.Not.Exist.Anywhere"));

        var again = TestHost.Analyzer(cache: cache);
        var report = await again.Analyzer.AnalyzeAsync(new PackageQuery("Does.Not.Exist.Anywhere"));

        Assert.Empty(again.Handler.Requests);
        Assert.Equal(Severity.Block, report.Verdict);
    }

    [Theory]
    [InlineData("1.0", "1.0.0")]
    [InlineData("1.0.0.0", "1.0.0")]
    [InlineData("1.2.3.4", "1.2.3.4")]
    [InlineData("01.02.03", "1.2.3")]
    [InlineData("1.0.0-Beta.1+sha.abc", "1.0.0-Beta.1")]
    [InlineData("[1.0,2.0)", "[1.0,2.0)")]
    public void Versions_are_normalized_like_nuget(string input, string expected) =>
        Assert.Equal(expected, VersionUtil.Normalize(input));
}

public class CliTests
{
    private static async Task<(int Code, string Out, string Err)> RunAsync(string stdin, params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var app = new App(new StringReader(stdin), stdout, stderr, new FixtureHandler(), new FixedClock(TestHost.Today));
        var code = await app.RunAsync([args[0], "--no-cache", .. args[1..]]);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task Check_exit_codes_follow_fail_on()
    {
        Assert.Equal(0, (await RunAsync("", "check", "Newtonsoft.Json")).Code);
        Assert.Equal(2, (await RunAsync("", "check", "Newtonsoft.Jsonn")).Code);
        Assert.Equal(0, (await RunAsync("", "check", "Contoso.YoungPkg")).Code);
        Assert.Equal(1, (await RunAsync("", "check", "Contoso.YoungPkg", "--fail-on", "warn")).Code);
        Assert.Equal(0, (await RunAsync("", "check", "Newtonsoft.Jsonn", "--fail-on", "never")).Code);
    }

    [Fact]
    public async Task Check_prints_text_report_with_suggestion()
    {
        var (_, output, _) = await RunAsync("", "check", "Newtonsoft.Jsonn@13.0.3");

        Assert.Contains("BLOCK Newtonsoft.Jsonn@13.0.3", output);
        Assert.Contains("did you mean: Newtonsoft.Json", output);
        Assert.Contains("1 blocked", output);
    }

    [Fact]
    public async Task Usage_errors_return_64()
    {
        Assert.Equal(64, (await RunAsync("", "check")).Code);
        Assert.Equal(64, (await RunAsync("", "frobnicate")).Code);
        Assert.Equal(64, (await RunAsync("", "check", "X", "--format", "yaml")).Code);
    }

    [Fact]
    public async Task Hook_command_reads_stdin_and_writes_decision()
    {
        var input = """{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"dotnet add package Sytem.Text.Json"}}""";

        var (code, output, _) = await RunAsync(input, "hook");

        Assert.Equal(0, code);
        var decision = JsonNode.Parse(output)!["hookSpecificOutput"]!;
        Assert.Equal("deny", decision["permissionDecision"]!.GetValue<string>());
        Assert.Contains("System.Text.Json", decision["permissionDecisionReason"]!.GetValue<string>());
    }

    [Fact]
    public async Task Guard_check_only_blocks_bad_commands_without_running_them()
    {
        var bad = await RunAsync("", "guard", "--check-only", "--", "dotnet", "add", "package", "Newtonsoft.Jsonn");
        var good = await RunAsync("", "guard", "--check-only", "--", "dotnet", "add", "package", "Newtonsoft.Json");

        Assert.Equal(2, bad.Code);
        Assert.Contains("command not run", bad.Err);
        Assert.Equal(0, good.Code);
    }

    [Fact]
    public async Task Scan_writes_sarif_for_project_tree()
    {
        var dir = TestHost.TempDirectory();
        File.WriteAllText(Path.Combine(dir, "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
                <PackageReference Include="Microsft.Extensions.Logging" Version="9.0.0" />
              </ItemGroup>
            </Project>
            """);
        var sarifPath = Path.Combine(dir, "out.sarif");

        var (code, _, _) = await RunAsync("", "scan", dir, "--format", "sarif", "--output", sarifPath);

        Assert.Equal(2, code);
        var results = JsonNode.Parse(File.ReadAllText(sarifPath))!["runs"]![0]!["results"]!.AsArray();
        var result = Assert.Single(results);
        Assert.Equal("App.csproj", result!["locations"]![0]!["physicalLocation"]!["artifactLocation"]!["uri"]!.GetValue<string>());
        Assert.Equal(4, result["locations"]![0]!["physicalLocation"]!["region"]!["startLine"]!.GetValue<int>());
    }

    [Fact]
    public async Task From_file_reads_msbuild_lines_and_applies_central_versions()
    {
        var dir = TestHost.TempDirectory();
        var list = Path.Combine(dir, "slopsentry.packages.txt");
        File.WriteAllLines(list, [
            "System.Text.Encodings.Web||/repo/App.csproj",
            "System.Text.Encodings.Web|4.5.0|/repo/App.csproj|central",
            "Newtonsoft.Json|13.0.1|/repo/App.csproj",
        ]);

        var queries = App.ReadSpecFile(list);
        var (code, output, _) = await RunAsync("", "check", "--from-file", list, "--format", "msbuild");

        Assert.Equal(["System.Text.Encodings.Web@4.5.0", "Newtonsoft.Json@13.0.1"], queries.Select(q => q.ToString()));
        Assert.Equal(0, code);
        Assert.Contains("/repo/App.csproj: warning SLOP031:", output);
    }
}
