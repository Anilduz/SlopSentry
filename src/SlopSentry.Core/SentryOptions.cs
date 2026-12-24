namespace SlopSentry;

/// <summary>Thresholds and switches for the analyzer. Defaults are deliberately conservative.</summary>
public sealed record SentryOptions
{
    /// <summary>The v3 service index of the NuGet feed to vet against.</summary>
    public Uri ServiceIndex { get; init; } = new("https://api.nuget.org/v3/index.json");

    /// <summary>The npm registry base URL.</summary>
    public Uri NpmRegistry { get; init; } = new("https://registry.npmjs.org/");

    /// <summary>The npm downloads API base URL.</summary>
    public Uri NpmDownloadsApi { get; init; } = new("https://api.npmjs.org/");

    /// <summary>The PyPI JSON API base URL.</summary>
    public Uri PyPiBaseUrl { get; init; } = new("https://pypi.org/");

    /// <summary>The OSV.dev API base URL for cross-ecosystem vulnerability checks.</summary>
    public Uri OsvApiBaseUrl { get; init; } = new("https://api.osv.dev/");

    /// <summary>When true, supplements registry metadata with OSV.dev CVE/GHSA vulnerability lookups.</summary>
    public bool EnableOsvLookup { get; init; } = true;

    /// <summary>Packages whose first version is younger than this get a warning.</summary>
    public int WarnAgeDays { get; init; } = 30;

    /// <summary>Packages whose first version is younger than this are blocked. 0 disables.</summary>
    public int BlockAgeDays { get; init; } = 3;

    /// <summary>Packages with fewer total downloads than this get a warning.</summary>
    public long MinDownloads { get; init; } = 1_000;

    /// <summary>A lookalike match is downgraded to info when the package itself has at least this many downloads.</summary>
    public long EstablishedDownloads { get; init; } = 1_000_000;

    /// <summary>Vulnerabilities at or above this advisory severity (0 low .. 3 critical) block instead of warn. 4 disables.</summary>
    public int BlockVulnerabilitySeverity { get; init; } = 4;

    public bool IncludePrerelease { get; init; } = true;

    /// <summary>Clock used for age checks; injectable for tests.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
}
