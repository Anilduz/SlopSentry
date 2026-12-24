using SlopSentry.Heuristics;
using SlopSentry.NuGet;
using SlopSentry.Registries;

namespace SlopSentry;

/// <summary>Turns registry facts and name heuristics into a verdict for each package.</summary>
public sealed class PackageAnalyzer
{
    private readonly IReadOnlyDictionary<PackageEcosystem, IRegistryClient> _clients;
    private readonly SentryOptions _options;
    private readonly IReadOnlyDictionary<PackageEcosystem, LookalikeDetector> _detectors;
    private readonly Allowlist _allowlist;
    private readonly OsvClient? _osv;

    public PackageAnalyzer(NuGetFeedClient client, SentryOptions? options = null, Allowlist? allowlist = null, LookalikeDetector? detector = null)
        : this(
            new Dictionary<PackageEcosystem, IRegistryClient> { [PackageEcosystem.NuGet] = client },
            options,
            allowlist,
            detector is null ? null : new Dictionary<PackageEcosystem, LookalikeDetector> { [PackageEcosystem.NuGet] = detector })
    {
    }

    public PackageAnalyzer(
        IReadOnlyDictionary<PackageEcosystem, IRegistryClient> clients,
        SentryOptions? options = null,
        Allowlist? allowlist = null,
        IReadOnlyDictionary<PackageEcosystem, LookalikeDetector>? detectors = null,
        OsvClient? osv = null)
    {
        _clients = clients;
        _options = options ?? new SentryOptions();
        _allowlist = allowlist ?? Allowlist.Empty;
        _osv = osv;
        _detectors = detectors ?? new Dictionary<PackageEcosystem, LookalikeDetector>
        {
            [PackageEcosystem.NuGet] = LookalikeDetector.For(PackageEcosystem.NuGet),
            [PackageEcosystem.Npm] = LookalikeDetector.For(PackageEcosystem.Npm),
            [PackageEcosystem.PyPi] = LookalikeDetector.For(PackageEcosystem.PyPi),
        };
    }

    public static PackageAnalyzer CreateMultiEcosystem(
        HttpClient http,
        SentryOptions? options = null,
        IResponseCache? cache = null,
        Allowlist? allowlist = null)
    {
        var opts = options ?? new SentryOptions();
        var clients = new Dictionary<PackageEcosystem, IRegistryClient>
        {
            [PackageEcosystem.NuGet] = new NuGetFeedClient(http, opts, cache),
            [PackageEcosystem.Npm] = new NpmRegistryClient(http, opts, cache),
            [PackageEcosystem.PyPi] = new PyPiRegistryClient(http, opts, cache),
        };
        var osv = opts.EnableOsvLookup ? new OsvClient(http, opts, cache) : null;
        return new PackageAnalyzer(clients, opts, allowlist, osv: osv);
    }

    public async Task<IReadOnlyList<PackageReport>> AnalyzeManyAsync(IEnumerable<PackageQuery> queries, CancellationToken ct = default)
    {
        var list = queries.ToList();
        var results = new PackageReport[list.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, list.Count), new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = ct },
            async (i, token) => results[i] = await AnalyzeAsync(list[i], token).ConfigureAwait(false)).ConfigureAwait(false);
        return results;
    }

    public async Task<PackageReport> AnalyzeAsync(PackageQuery query, CancellationToken ct = default)
    {
        if (_allowlist.IsAllowed(query.Id, query.Version))
        {
            return new PackageReport(query, Severity.Pass, [], null, Allowlisted: true);
        }

        var detector = DetectorFor(query.Ecosystem);

        if (!NameSimilarity.IsValidPackageId(query.Id, query.Ecosystem))
        {
            return InvalidId(query, detector);
        }

        if (!_clients.TryGetValue(query.Ecosystem, out var client))
        {
            return Report(query, [new Finding(Rules.LookupFailed.Id, Severity.Warn,
                $"No registry client configured for ecosystem '{query.Ecosystem.ToShortName()}'.")], null);
        }

        var facts = await client.GetFactsAsync(query, ct).ConfigureAwait(false);
        var findings = new List<Finding>();
        var lookalike = detector.Detect(query.Id);

        if (facts.LookupError is not null)
        {
            findings.Add(new Finding(Rules.LookupFailed.Id, Severity.Warn, $"Could not vet '{query.Id}': {facts.LookupError}"));
            if (lookalike is not null)
            {
                findings.Add(LookalikeFinding(query, lookalike, facts, detector, establishedKnown: false));
            }
            return Report(query, findings, facts);
        }

        if (!facts.Exists)
        {
            var hint = lookalike is null ? "" : $" It is {lookalike.Detail}.";
            findings.Add(new Finding(Rules.NotFound.Id, Severity.Block,
                $"'{query.Id}' does not exist on {client.FeedName}. It may be a hallucinated name that anyone could register.{hint}",
                SuggestionFor(query.Id, lookalike, detector)));
            return Report(query, findings, facts);
        }

        if (query.Version is not null && !facts.VersionExists)
        {
            findings.Add(new Finding(Rules.VersionNotFound.Id, Severity.Block,
                $"'{query.Id}' has no version {query.Version} ({facts.VersionCount} version(s) published).",
                facts.LatestListedVersion is null ? null : $"{facts.Id}@{facts.LatestListedVersion}"));
        }

        if (_osv is not null && facts.ResolvedVersion is { Length: > 0 } resolvedVer)
        {
            var osvVulns = await _osv.QueryAsync(query.Ecosystem, facts.Id, resolvedVer, ct).ConfigureAwait(false);
            if (osvVulns.Count > 0)
            {
                var merged = facts.Vulnerabilities
                    .Concat(osvVulns)
                    .DistinctBy(v => v.AdvisoryUrl, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                facts = facts with { Vulnerabilities = merged };
            }
        }

        AddAgeAndPopularity(facts, findings);
        AddVersionHealth(facts, client.FeedName, findings);
        if (query.Ecosystem == PackageEcosystem.NuGet)
        {
            AddPrefixOwnership(query, facts, findings);
        }

        if (lookalike is not null)
        {
            findings.Add(LookalikeFinding(query, lookalike, facts, detector, establishedKnown: true));
        }

        if (facts.SearchError is not null)
        {
            findings.Add(new Finding(Rules.LookupFailed.Id, Severity.Info,
                "Search service unreachable, so download count and prefix verification were skipped."));
        }

        return Report(query, findings, facts);
    }

    private LookalikeDetector DetectorFor(PackageEcosystem ecosystem) =>
        _detectors.TryGetValue(ecosystem, out var d) ? d : LookalikeDetector.For(ecosystem);

    private static PackageReport InvalidId(PackageQuery query, LookalikeDetector detector)
    {
        var glyph = detector.Popular.BySkeleton(query.Id);
        var ecosystemLabel = query.Ecosystem switch
        {
            PackageEcosystem.Npm => "npm",
            PackageEcosystem.PyPi => "PyPI",
            _ => "NuGet",
        };
        var message = NameSimilarity.IsAscii(query.Id)
            ? $"'{query.Id}' is not a valid {ecosystemLabel} package id."
            : $"'{query.Id}' contains non-ASCII characters; {ecosystemLabel} ids are ASCII, so this is likely a homoglyph trick.";
        if (glyph is not null)
        {
            message += $" It is visually identical to '{glyph}'.";
        }
        return Report(query, [new Finding(Rules.InvalidId.Id, Severity.Block, message, glyph)], null);
    }

    private void AddAgeAndPopularity(PackageFacts facts, List<Finding> findings)
    {
        if (facts.FirstPublished is { } first)
        {
            var age = _options.Clock.GetUtcNow() - first;
            var days = Math.Max(0, (int)age.TotalDays);
            if (_options.BlockAgeDays > 0 && age < TimeSpan.FromDays(_options.BlockAgeDays))
            {
                findings.Add(new Finding(Rules.NewPackage.Id, Severity.Block,
                    $"'{facts.Id}' was first published {Ago(days)} ({first:yyyy-MM-dd}); brand-new packages are how slopsquatters cash in."));
            }
            else if (age < TimeSpan.FromDays(_options.WarnAgeDays))
            {
                findings.Add(new Finding(Rules.NewPackage.Id, Severity.Warn,
                    $"'{facts.Id}' was first published {Ago(days)} ({first:yyyy-MM-dd}), less than {_options.WarnAgeDays} days ago."));
            }
        }

        if (facts.TotalDownloads is { } downloads && downloads < _options.MinDownloads)
        {
            findings.Add(new Finding(Rules.LowDownloads.Id, Severity.Warn,
                $"'{facts.Id}' has only {downloads:N0} total downloads (threshold {_options.MinDownloads:N0})."));
        }
    }

    private void AddVersionHealth(PackageFacts facts, string feedName, List<Finding> findings)
    {
        var label = facts.ResolvedVersion is null ? facts.Id : $"{facts.Id} {facts.ResolvedVersion}";

        if (!facts.AnyListedVersion)
        {
            findings.Add(new Finding(Rules.Unlisted.Id, Severity.Warn,
                $"Every version of '{facts.Id}' is unlisted. Owners and {feedName} unlist broken or malicious releases."));
        }
        else if (facts.Listed == false)
        {
            findings.Add(new Finding(Rules.Unlisted.Id, Severity.Warn, $"{label} is unlisted.",
                facts.LatestListedVersion is null ? null : $"{facts.Id}@{facts.LatestListedVersion}"));
        }

        if (facts.Deprecation is { } deprecation)
        {
            var reasons = deprecation.Reasons.Count > 0 ? string.Join(", ", deprecation.Reasons) : "deprecated";
            var message = $"{label} is deprecated ({reasons}).";
            if (!string.IsNullOrWhiteSpace(deprecation.Message))
            {
                // Owners write multi-line messages; keep findings on one line for MSBuild and SARIF consumers.
                message += " " + string.Join(' ', deprecation.Message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            }
            findings.Add(new Finding(Rules.Deprecated.Id, Severity.Warn, message, deprecation.AlternatePackageId));
        }

        if (facts.Vulnerabilities.Count > 0)
        {
            var worst = facts.Vulnerabilities.Max(v => v.Severity);
            var severity = worst >= _options.BlockVulnerabilitySeverity ? Severity.Block : Severity.Warn;
            var details = string.Join("; ", facts.Vulnerabilities.Select(v => $"{v.SeverityName} {v.AdvisoryUrl}"));
            findings.Add(new Finding(Rules.Vulnerable.Id, severity,
                $"{label} has {facts.Vulnerabilities.Count} known vulnerabilit{(facts.Vulnerabilities.Count == 1 ? "y" : "ies")}: {details}",
                facts.LatestListedVersion is { } latest && latest != facts.ResolvedVersion ? $"{facts.Id}@{latest}" : null));
        }
    }

    private void AddPrefixOwnership(PackageQuery query, PackageFacts facts, List<Finding> findings)
    {
        var prefix = PopularPackages.ReservedPrefixes.FirstOrDefault(p => query.Id.StartsWith(p, StringComparison.OrdinalIgnoreCase));
        if (prefix is null || facts.Verified != false)
        {
            return;
        }
        var severity = IsEstablished(facts) ? Severity.Info : Severity.Block;
        findings.Add(new Finding(Rules.UnverifiedPrefix.Id, severity,
            $"'{facts.Id}' uses the reserved prefix '{prefix}' but nuget.org does not show it as published by the verified prefix owner"
            + (facts.Owners.Count > 0 ? $" (owners: {string.Join(", ", facts.Owners)})." : ".")));
    }

    private Finding LookalikeFinding(PackageQuery query, LookalikeMatch match, PackageFacts facts, LookalikeDetector detector, bool establishedKnown)
    {
        var rule = match.Kind is LookalikeKind.PrefixTypo or LookalikeKind.PrefixGlued ? Rules.PrefixLookalike : Rules.Lookalike;
        var severity = match.Kind is LookalikeKind.Decorated or LookalikeKind.PrefixGlued or LookalikeKind.MissingPrefix
            ? Severity.Warn
            : Severity.Block;

        if (establishedKnown && IsEstablished(facts))
        {
            severity = Severity.Info;
        }
        else if (establishedKnown && facts.TotalDownloads is null && facts.FirstPublished is { } first
                 && _options.Clock.GetUtcNow() - first > TimeSpan.FromDays(365))
        {
            // Without download counts, a package that has existed for over a year is less likely to be a fresh squat.
            severity = (Severity)Math.Min((int)severity, (int)Severity.Warn);
        }

        var note = severity == Severity.Info ? " It is widely used, so this is probably a legitimate sibling package." : "";
        return new Finding(rule.Id, severity, $"'{query.Id}' is {match.Detail}.{note}", SuggestionFor(query.Id, match, detector));
    }

    private bool IsEstablished(PackageFacts facts) =>
        facts.Verified == true || facts.TotalDownloads >= _options.EstablishedDownloads;

    private static string? SuggestionFor(string id, LookalikeMatch? match, LookalikeDetector detector)
    {
        if (match is not null && !match.Target.EndsWith('.') && !match.Target.EndsWith('/'))
        {
            return match.Target;
        }
        if (match is not null && match.Target.EndsWith('/'))
        {
            var slash = id.IndexOf('/');
            if (slash > 0)
            {
                var corrected = match.Target + id[(slash + 1)..];
                if (detector.Popular.FindExact(corrected) is { } exact)
                {
                    return exact;
                }
            }
        }
        if (match is not null && match.Target.EndsWith('.'))
        {
            // Prefix match: swap the bad leading segment(s) for the real prefix and see if that is a known package.
            var targetSegments = match.Target.TrimEnd('.').Split('.').Length;
            var rest = string.Join('.', id.Split('.').Skip(targetSegments));
            var corrected = match.Target + rest;
            if (detector.Popular.Contains(corrected))
            {
                return detector.Popular.Ids.First(i => i.Equals(corrected, StringComparison.OrdinalIgnoreCase));
            }
        }
        return detector.Nearest(id, 1).FirstOrDefault();
    }

    private static string Ago(int days) => days switch
    {
        0 => "today",
        1 => "yesterday",
        _ => $"{days} days ago",
    };

    private static PackageReport Report(PackageQuery query, List<Finding> findings, PackageFacts? facts) =>
        new(query, findings.Count == 0 ? Severity.Pass : findings.Max(f => f.Severity), findings, facts);
}
