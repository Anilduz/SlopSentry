using System.Diagnostics;
using SlopSentry.Manifests;

namespace SlopSentry.Tests;

public class ManifestTests
{
    [Fact]
    public void Reads_package_references_with_lines_and_skips_comments_and_updates()
    {
        var refs = ManifestReader.Parse("""
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Serilog" Version="4.1.0" />
                <!-- <PackageReference Include="Commented.Out" Version="1.0.0" /> -->
                <PackageReference Include="Polly"
                                  Version="8.5.0" />
                <PackageReference Update="Serilog" Version="4.2.0" />
                <PackageReference Include="$(GeneratedId)" />
                <PackageReference Include='Dapper' VersionOverride='2.1.35' />
              </ItemGroup>
            </Project>
            """, "App.csproj");

        Assert.Equal(["Serilog", "Polly", "Dapper"], refs.Select(r => r.Id));
        Assert.Equal([3, 5, 9], refs.Select(r => r.Line));
        Assert.Equal("2.1.35", refs[2].Version);
    }

    [Fact]
    public void Reads_packages_config()
    {
        var refs = ManifestReader.Parse("""
            <?xml version="1.0" encoding="utf-8"?>
            <packages>
              <package id="EntityFramework" version="6.4.4" targetFramework="net48" />
              <package id="Contoso.Legacy" version="1.0.0" />
            </packages>
            """);

        Assert.Equal(["EntityFramework", "Contoso.Legacy"], refs.Select(r => r.Id));
        Assert.Equal("6.4.4", refs[0].Version);
    }

    [Fact]
    public void Central_package_versions_fill_in_missing_versions()
    {
        var dir = TestHost.TempDirectory();
        File.WriteAllText(Path.Combine(dir, "Directory.Packages.props"), """
            <Project>
              <ItemGroup>
                <PackageVersion Include="Serilog" Version="4.1.0" />
              </ItemGroup>
            </Project>
            """);
        Directory.CreateDirectory(Path.Combine(dir, "src", "App"));
        File.WriteAllText(Path.Combine(dir, "src", "App", "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup><PackageReference Include="Serilog" /></ItemGroup>
            </Project>
            """);
        Directory.CreateDirectory(Path.Combine(dir, "src", "App", "obj"));
        File.WriteAllText(Path.Combine(dir, "src", "App", "obj", "Ignored.csproj"), "<PackageReference Include=\"Ignored\" />");

        var refs = ManifestScanner.Scan(dir);

        Assert.All(refs, r => Assert.Equal("4.1.0", r.Version));
        Assert.DoesNotContain(refs, r => r.Id == "Ignored");
        Assert.Contains(refs, r => r.File.EndsWith("App.csproj", StringComparison.Ordinal));
    }

    [Fact]
    public void Ranges_and_properties_are_not_treated_as_exact_versions()
    {
        Assert.Null(new ManifestReference("A", "[1.0,2.0)", "f", 1).ToQuery().Version);
        Assert.Null(new ManifestReference("A", "$(SerilogVersion)", "f", 1).ToQuery().Version);
        Assert.Null(new ManifestReference("A", "8.*", "f", 1).ToQuery().Version);
        Assert.Equal("1.2.3", new ManifestReference("A", "[1.2.3]", "f", 1).ToQuery().Version);
    }

    [Fact]
    public void Changed_mode_reports_only_packages_added_since_HEAD()
    {
        var dir = TestHost.TempDirectory();
        Git(dir, "init", "-q", "-b", "main");
        var csproj = Path.Combine(dir, "App.csproj");
        File.WriteAllText(csproj, """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup><PackageReference Include="Serilog" Version="4.1.0" /></ItemGroup>
            </Project>
            """);
        Git(dir, "add", ".");
        Git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init");

        File.WriteAllText(csproj, """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Serilog" Version="4.2.0" />
                <PackageReference Include="Newtonsoft.Jsonn" Version="13.0.3" />
              </ItemGroup>
            </Project>
            """);
        File.WriteAllText(Path.Combine(dir, "packages.config"), "<packages><package id=\"Brand.New\" version=\"1.0.0\" /></packages>");

        var added = ManifestScanner.OnlyNew(ManifestScanner.Scan(dir), dir);

        Assert.Equal(["Brand.New", "Newtonsoft.Jsonn"], added.Select(r => r.Id).Order());
    }

    private static void Git(string dir, params string[] args)
    {
        var psi = new ProcessStartInfo("git") { WorkingDirectory = dir, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }
        using var p = Process.Start(psi)!;
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, p.StandardError.ReadToEnd());
    }
}

public class AllowlistTests
{
    [Fact]
    public void Supports_globs_exact_ids_versions_and_comments()
    {
        var allowlist = new Allowlist([
            "# internal feed",
            "Contoso.*            # all internal packages",
            "Exact.Package",
            "Pinned.Package@1.2.3",
            "",
        ]);

        Assert.Equal(3, allowlist.Count);
        Assert.True(allowlist.IsAllowed("contoso.anything"));
        Assert.True(allowlist.IsAllowed("Exact.Package", "9.9.9"));
        Assert.False(allowlist.IsAllowed("Exact.Package.Extra"));
        Assert.True(allowlist.IsAllowed("Pinned.Package", "1.2.3.0"));
        Assert.False(allowlist.IsAllowed("Pinned.Package", "1.2.4"));
        Assert.False(allowlist.IsAllowed("Pinned.Package"));
    }

    [Fact]
    public void Is_discovered_upwards_but_not_past_the_repository_root()
    {
        var root = TestHost.TempDirectory();
        var repo = Path.Combine(root, "repo");
        var nested = Path.Combine(repo, "src", "App");
        Directory.CreateDirectory(nested);
        Directory.CreateDirectory(Path.Combine(repo, ".git"));
        File.WriteAllText(Path.Combine(root, Allowlist.DefaultFileName), "Outside.*");

        Assert.Null(Allowlist.Discover(nested));

        File.WriteAllText(Path.Combine(repo, Allowlist.DefaultFileName), "Inside.*");
        Assert.Equal(Path.Combine(repo, Allowlist.DefaultFileName), Allowlist.Discover(nested));
    }
}
