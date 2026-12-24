namespace SlopSentry;

/// <summary>How bad a finding is. The verdict of a package is the highest severity among its findings.</summary>
public enum Severity
{
    Pass = 0,
    Info = 1,
    Warn = 2,
    Block = 3,
}

/// <summary>Supported package ecosystems.</summary>
public enum PackageEcosystem
{
    NuGet = 0,
    Npm = 1,
    PyPi = 2,
}

public static class PackageEcosystemExtensions
{
    public static string ToShortName(this PackageEcosystem ecosystem) => ecosystem switch
    {
        PackageEcosystem.Npm => "npm",
        PackageEcosystem.PyPi => "pypi",
        _ => "nuget",
    };

    public static string DefaultRegistryName(this PackageEcosystem ecosystem) => ecosystem switch
    {
        PackageEcosystem.Npm => "npmjs.org",
        PackageEcosystem.PyPi => "pypi.org",
        _ => "nuget.org",
    };

    public static bool TryParse(string? value, out PackageEcosystem ecosystem)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case "nuget" or "dotnet" or "csharp":
                ecosystem = PackageEcosystem.NuGet;
                return true;
            case "npm" or "node" or "js" or "javascript" or "ts" or "typescript":
                ecosystem = PackageEcosystem.Npm;
                return true;
            case "pypi" or "pip" or "python" or "py":
                ecosystem = PackageEcosystem.PyPi;
                return true;
            default:
                ecosystem = PackageEcosystem.NuGet;
                return false;
        }
    }
}

/// <summary>Client that fetches live (or cached/fixture) metadata about a package from its registry.</summary>
public interface IRegistryClient
{
    PackageEcosystem Ecosystem { get; }
    string FeedName { get; }
    Task<PackageFacts> GetFactsAsync(PackageQuery query, CancellationToken ct = default);
}

/// <summary>Where a package reference came from (a manifest line, or a command an agent wanted to run).</summary>
public sealed record SourceLocation(string File, int Line = 0);

/// <summary>A package the caller wants to vet. <see cref="Version"/> is null when no exact version is known.</summary>
public sealed record PackageQuery(
    string Id,
    string? Version = null,
    SourceLocation? Location = null,
    PackageEcosystem Ecosystem = PackageEcosystem.NuGet)
{
    public override string ToString()
    {
        var baseName = Version is null ? Id : $"{Id}@{Version}";
        return Ecosystem == PackageEcosystem.NuGet ? baseName : $"{Ecosystem.ToShortName()}:{baseName}";
    }
}

public sealed record Finding(string RuleId, Severity Severity, string Message, string? Suggestion = null);

/// <summary>What the registry told us about a package. Null members mean "unknown", not "zero".</summary>
public sealed record PackageFacts
{
    public required string Id { get; init; }
    public bool Exists { get; init; }
    public string? ResolvedVersion { get; init; }
    public string? LatestListedVersion { get; init; }
    public bool VersionExists { get; init; } = true;
    public bool? Listed { get; init; }
    public bool AnyListedVersion { get; init; } = true;
    public DateTimeOffset? FirstPublished { get; init; }
    public long? TotalDownloads { get; init; }
    public bool? Verified { get; init; }
    public IReadOnlyList<string> Owners { get; init; } = [];
    public int VersionCount { get; init; }
    public DeprecationInfo? Deprecation { get; init; }
    public IReadOnlyList<VulnerabilityInfo> Vulnerabilities { get; init; } = [];
    /// <summary>Set when the registry itself could not be read; existence is then unknown.</summary>
    public string? LookupError { get; init; }

    /// <summary>Set when only the search service failed; download and verification checks are skipped.</summary>
    public string? SearchError { get; init; }
}

public sealed record DeprecationInfo(IReadOnlyList<string> Reasons, string? Message, string? AlternatePackageId);

public sealed record VulnerabilityInfo(string AdvisoryUrl, int Severity)
{
    public string SeverityName => Severity switch
    {
        0 => "low",
        1 => "moderate",
        2 => "high",
        3 => "critical",
        _ => "unknown",
    };
}

public sealed record PackageReport(
    PackageQuery Query,
    Severity Verdict,
    IReadOnlyList<Finding> Findings,
    PackageFacts? Facts,
    bool Allowlisted = false)
{
    /// <summary>The single most useful "did you mean" from the findings, if any.</summary>
    public string? Suggestion => Findings
        .Where(f => f.Suggestion is not null)
        .OrderByDescending(f => f.Severity)
        .Select(f => f.Suggestion)
        .FirstOrDefault();
}
