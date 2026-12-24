namespace SlopSentry;

public sealed record RuleDescriptor(string Id, string Name, Severity DefaultSeverity, string Description);

/// <summary>Every rule SlopSentry can report. Ids are stable and used by SARIF output and suppressions.</summary>
public static class Rules
{
    public static readonly RuleDescriptor NotFound = new("SLOP001", "PackageNotFound", Severity.Block,
        "The package id does not exist on the feed. Agents hallucinate plausible names; attackers register them (slopsquatting).");

    public static readonly RuleDescriptor VersionNotFound = new("SLOP002", "VersionNotFound", Severity.Block,
        "The package exists but the requested version was never published.");

    public static readonly RuleDescriptor InvalidId = new("SLOP003", "InvalidPackageId", Severity.Block,
        "The id contains characters the registry does not allow, often look-alike Unicode letters (homoglyphs).");

    public static readonly RuleDescriptor Lookalike = new("SLOP010", "LookalikeOfPopularPackage", Severity.Block,
        "The id is a near-miss of a popular package: small edit distance, homoglyph, separator swap, reordered or decorated name.");

    public static readonly RuleDescriptor PrefixLookalike = new("SLOP011", "LookalikeOfReservedPrefix", Severity.Block,
        "The id starts with a misspelling of a well-known vendor prefix or scope such as Microsoft., System., Azure. or @types/.");

    public static readonly RuleDescriptor UnverifiedPrefix = new("SLOP012", "UnverifiedReservedPrefix", Severity.Block,
        "The id uses a well-known vendor prefix, but nuget.org does not mark it as coming from the verified prefix owner.");

    public static readonly RuleDescriptor NewPackage = new("SLOP020", "RecentlyPublished", Severity.Warn,
        "The package's first version was published only recently.");

    public static readonly RuleDescriptor LowDownloads = new("SLOP021", "LowDownloadCount", Severity.Warn,
        "The package has very few downloads across all versions.");

    public static readonly RuleDescriptor Deprecated = new("SLOP030", "DeprecatedVersion", Severity.Warn,
        "The selected version is deprecated by its owner.");

    public static readonly RuleDescriptor Vulnerable = new("SLOP031", "VulnerableVersion", Severity.Warn,
        "The selected version has known vulnerabilities (GitHub Advisory Database via nuget.org).");

    public static readonly RuleDescriptor Unlisted = new("SLOP032", "UnlistedVersion", Severity.Warn,
        "The selected version, or every version, is unlisted. Owners unlist broken or malicious releases.");

    public static readonly RuleDescriptor LookupFailed = new("SLOP090", "LookupFailed", Severity.Warn,
        "The feed could not be queried, so the package could not be vetted.");

    public static IReadOnlyList<RuleDescriptor> All { get; } =
    [
        NotFound, VersionNotFound, InvalidId, Lookalike, PrefixLookalike, UnverifiedPrefix,
        NewPackage, LowDownloads, Deprecated, Vulnerable, Unlisted, LookupFailed,
    ];

    public static RuleDescriptor? Find(string id) => All.FirstOrDefault(r => r.Id == id);

    public const string HelpUriBase = "https://github.com/Anilduz/SlopSentry#rules";
}
