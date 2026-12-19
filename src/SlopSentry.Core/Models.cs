namespace SlopSentry;

/// <summary>How bad a finding is. The verdict of a package is the highest severity among its findings.</summary>
public enum Severity
{
    Pass = 0,
    Info = 1,
    Warn = 2,
    Block = 3,
}

/// <summary>Where a package reference came from (a manifest line, or a command an agent wanted to run).</summary>
public sealed record SourceLocation(string File, int Line = 0);

/// <summary>A package the caller wants to vet. <see cref="Version"/> is null when no exact version is known.</summary>
public sealed record PackageQuery(string Id, string? Version = null, SourceLocation? Location = null)
{
    public override string ToString() => Version is null ? Id : $"{Id}@{Version}";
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
