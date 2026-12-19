using System.Text.Json.Nodes;
using SlopSentry.Hooks;

namespace SlopSentry.Tests;

public class CommandParserTests
{
    [Theory]
    [InlineData("dotnet add package Newtonsoft.Json", "Newtonsoft.Json", null, "dotnet add package")]
    [InlineData("dotnet add src/App/App.csproj package Serilog --version 4.1.0", "Serilog", "4.1.0", "dotnet add package")]
    [InlineData("dotnet add package Serilog -v 4.1.0 --no-restore", "Serilog", "4.1.0", "dotnet add package")]
    [InlineData("dotnet add package Polly --source https://api.nuget.org/v3/index.json", "Polly", null, "dotnet add package")]
    [InlineData("dotnet package add Dapper@2.1.35 --project src/App", "Dapper", "2.1.35", "dotnet package add")]
    [InlineData("dotnet tool install -g dotnet-ef --version 9.0.0", "dotnet-ef", "9.0.0", "dotnet tool install")]
    [InlineData("dotnet tool install dotnet-ef -v minimal", "dotnet-ef", null, "dotnet tool install")]
    [InlineData("dnx dotnetsay", "dotnetsay", null, "dnx")]
    [InlineData("nuget install Contoso.Lib -Version 1.2.3 -OutputDirectory packages", "Contoso.Lib", "1.2.3", "nuget install")]
    [InlineData("nuget.exe install Contoso.Lib", "Contoso.Lib", null, "nuget install")]
    [InlineData("Install-Package Contoso.Lib -Version 1.0.0 -ProjectName Web", "Contoso.Lib", "1.0.0", "Install-Package")]
    [InlineData("Install-Package -Id Contoso.Lib", "Contoso.Lib", null, "Install-Package")]
    [InlineData("paket add Contoso.Lib --version 2.0.0", "Contoso.Lib", "2.0.0", "paket add")]
    [InlineData("\"C:\\Program Files\\dotnet\\dotnet.exe\" add package Contoso.Lib", "Contoso.Lib", null, "dotnet add package")]
    [InlineData("/usr/share/dotnet/dotnet add package Contoso.Lib@1.0.0", "Contoso.Lib", "1.0.0", "dotnet add package")]
    public void Recognizes_install_commands(string command, string id, string? version, string via)
    {
        var intents = CommandParser.Parse(command);

        var intent = Assert.Single(intents);
        Assert.Equal(id, intent.Id);
        Assert.Equal(version, intent.Version);
        Assert.Equal(via, intent.Via);
    }

    [Fact]
    public void Finds_installs_inside_chains_and_wrapped_shells()
    {
        var intents = CommandParser.Parse(
            "cd src/Api && dotnet add package Foo.Bar; DOTNET_NOLOGO=1 dotnet add package Baz.Qux | tee log.txt\n" +
            "bash -c \"dotnet add package Inner.Pkg\" && pwsh -Command 'Install-Package Ps.Pkg'");

        Assert.Equal(["Foo.Bar", "Baz.Qux", "Inner.Pkg", "Ps.Pkg"], intents.Select(i => i.Id));
    }

    [Theory]
    [InlineData("dotnet build")]
    [InlineData("dotnet add reference ../Lib/Lib.csproj")]
    [InlineData("dotnet restore && dotnet test")]
    [InlineData("nuget install packages.config")]
    [InlineData("echo dotnet add package Foo")]
    [InlineData("dotnet add package $PKG")]
    [InlineData("git commit -m \"dotnet add package Foo\"")]
    public void Ignores_commands_that_install_nothing(string command) =>
        Assert.Empty(CommandParser.Parse(command));
}

public class HookHandlerTests
{
    private static HookHandler Handler(WarnAction onWarn = WarnAction.Ask)
    {
        var (analyzer, _) = TestHost.Analyzer();
        return new HookHandler((queries, ct) => analyzer.AnalyzeManyAsync(queries, ct), onWarn);
    }

    private static string BashInput(string command) => new JsonObject
    {
        ["session_id"] = "abc123",
        ["cwd"] = Path.GetTempPath(),
        ["hook_event_name"] = "PreToolUse",
        ["tool_name"] = "Bash",
        ["tool_input"] = new JsonObject { ["command"] = command, ["description"] = "Add a package" },
        ["tool_use_id"] = "toolu_01ABC123",
    }.ToJsonString();

    private static JsonNode Output(HookResult result) => JsonNode.Parse(result.Stdout!)!["hookSpecificOutput"]!;

    [Fact]
    public async Task Denies_hallucinated_package_with_documented_schema()
    {
        var result = await Handler().HandleAsync(BashInput("dotnet add package Newtonsoft.Jsonn"));

        Assert.Equal(0, result.ExitCode);
        var output = Output(result);
        Assert.Equal("PreToolUse", output["hookEventName"]!.GetValue<string>());
        Assert.Equal("deny", output["permissionDecision"]!.GetValue<string>());
        var reason = output["permissionDecisionReason"]!.GetValue<string>();
        Assert.Contains("Newtonsoft.Jsonn", reason);
        Assert.Contains("Did you mean 'Newtonsoft.Json'?", reason);
    }

    [Fact]
    public async Task Stays_silent_for_safe_packages_and_unrelated_commands()
    {
        var safe = await Handler().HandleAsync(BashInput("dotnet add package Newtonsoft.Json"));
        var unrelated = await Handler().HandleAsync(BashInput("ls -la && dotnet build"));

        Assert.Null(safe.Stdout);
        Assert.Null(unrelated.Stdout);
        Assert.Single(safe.Reports);
        Assert.Empty(unrelated.Reports);
    }

    [Theory]
    [InlineData(WarnAction.Ask, "ask")]
    [InlineData(WarnAction.Deny, "deny")]
    [InlineData(WarnAction.Allow, null)]
    public async Task Warnings_follow_the_on_warn_setting(WarnAction onWarn, string? expected)
    {
        var result = await Handler(onWarn).HandleAsync(BashInput("dotnet add package Contoso.YoungPkg"));

        if (expected is null)
        {
            Assert.Null(result.Stdout);
        }
        else
        {
            Assert.Equal(expected, Output(result)["permissionDecision"]!.GetValue<string>());
        }
    }

    [Fact]
    public async Task Edit_adding_package_reference_to_csproj_is_denied()
    {
        var input = new JsonObject
        {
            ["hook_event_name"] = "PreToolUse",
            ["tool_name"] = "Edit",
            ["tool_input"] = new JsonObject
            {
                ["file_path"] = "/repo/src/Api/Api.csproj",
                ["old_string"] = "<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />",
                ["new_string"] = "<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />\n    <PackageReference Include=\"Microsoft.Extensions.Logging.Abstraction\" Version=\"9.0.0\" />",
            },
        }.ToJsonString();

        var result = await Handler().HandleAsync(input);

        var report = Assert.Single(result.Reports);
        Assert.Equal("Microsoft.Extensions.Logging.Abstraction", report.Query.Id);
        Assert.Equal("deny", Output(result)["permissionDecision"]!.GetValue<string>());
    }

    [Fact]
    public async Task Edit_that_only_bumps_a_version_is_not_checked()
    {
        var input = new JsonObject
        {
            ["tool_name"] = "Edit",
            ["tool_input"] = new JsonObject
            {
                ["file_path"] = "Api.csproj",
                ["old_string"] = "<PackageReference Include=\"Contoso.Tiny\" Version=\"1.0.0\" />",
                ["new_string"] = "<PackageReference Include=\"Contoso.Tiny\" Version=\"1.0.1\" />",
            },
        }.ToJsonString();

        var result = await Handler().HandleAsync(input);

        Assert.Empty(result.Reports);
        Assert.Null(result.Stdout);
    }

    [Fact]
    public async Task Write_only_checks_packages_not_already_in_the_file()
    {
        var dir = TestHost.TempDirectory();
        var csproj = Path.Combine(dir, "App.csproj");
        File.WriteAllText(csproj, """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Contoso.Tiny" Version="1.0.0" />
              </ItemGroup>
            </Project>
            """);
        var input = new JsonObject
        {
            ["cwd"] = dir,
            ["tool_name"] = "Write",
            ["tool_input"] = new JsonObject
            {
                ["file_path"] = csproj,
                ["content"] = """
                    <Project Sdk="Microsoft.NET.Sdk">
                      <ItemGroup>
                        <PackageReference Include="Contoso.Tiny" Version="1.0.0" />
                        <PackageReference Include="Newtonsoft.Json.Official" Version="13.0.5" />
                      </ItemGroup>
                    </Project>
                    """,
            },
        }.ToJsonString();

        var result = await Handler().HandleAsync(input);

        var report = Assert.Single(result.Reports);
        Assert.Equal("Newtonsoft.Json.Official", report.Query.Id);
        Assert.Equal(4, report.Query.Location!.Line);
    }

    [Fact]
    public async Task MultiEdit_on_directory_packages_props_is_checked()
    {
        var input = new JsonObject
        {
            ["tool_name"] = "MultiEdit",
            ["tool_input"] = new JsonObject
            {
                ["file_path"] = "Directory.Packages.props",
                ["edits"] = new JsonArray(
                    new JsonObject { ["old_string"] = "</ItemGroup>", ["new_string"] = "<PackageVersion Include=\"Contoso.FreshPkg\" Version=\"0.1.0\" />\n</ItemGroup>" },
                    new JsonObject { ["old_string"] = "x", ["new_string"] = "y" }),
            },
        }.ToJsonString();

        var result = await Handler().HandleAsync(input);

        Assert.Equal("deny", Output(result)["permissionDecision"]!.GetValue<string>());
    }

    [Fact]
    public async Task Edits_to_non_manifest_files_are_ignored()
    {
        var input = new JsonObject
        {
            ["tool_name"] = "Write",
            ["tool_input"] = new JsonObject
            {
                ["file_path"] = "README.md",
                ["content"] = "<PackageReference Include=\"Newtonsoft.Jsonn\" />",
            },
        }.ToJsonString();

        Assert.Null((await Handler().HandleAsync(input)).Stdout);
    }

    [Fact]
    public async Task Malformed_input_is_a_non_blocking_error()
    {
        var result = await Handler().HandleAsync("{ not json");

        Assert.Equal(1, result.ExitCode);
        Assert.NotNull(result.Error);
        Assert.Null(result.Stdout);
    }
}
