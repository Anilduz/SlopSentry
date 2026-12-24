namespace SlopSentry.Heuristics;

public enum LookalikeKind
{
    SeparatorSwap,
    Homoglyph,
    Typo,
    Reordered,
    Decorated,
    PrefixTypo,
    PrefixGlued,
    MissingPrefix,
}

/// <summary>A suspicious resemblance between the id being checked and a popular id or vendor prefix.</summary>
public sealed record LookalikeMatch(LookalikeKind Kind, string Target, string Detail);

/// <summary>Finds popular packages (or vendor prefixes) that an id is a near-miss of.</summary>
public sealed class LookalikeDetector(PopularPackages popular)
{
    // Words attackers bolt onto real names to look like an endorsed variant: "Newtonsoft.Json.Official".
    // Ordinary sibling suffixes (.Core, .Extensions, .Abstractions) are deliberately not on this list.
    private static readonly HashSet<string> Decorations = new(StringComparer.Ordinal)
    {
        "official", "unofficial", "fixed", "patched", "updated", "latest", "secure", "safe", "free", "cracked", "new",
    };

    // Vendor names that are imitated by gluing them to the next word: "MicrosoftExtensions.Logging".
    private static readonly string[] GlueableVendors = ["microsoft", "system", "azure", "awssdk", "amazon"];

    public LookalikeDetector() : this(PopularPackages.Default)
    {
    }

    public static LookalikeDetector For(PackageEcosystem ecosystem) => new(PopularPackages.For(ecosystem));

    public PopularPackages Popular => popular;

    public PackageEcosystem Ecosystem => popular.Ecosystem;

    /// <summary>Returns the strongest lookalike match, or null when the id is either popular itself or not a near-miss.</summary>
    public LookalikeMatch? Detect(string id)
    {
        if (popular.Contains(id))
        {
            return null;
        }

        if (popular.BySeparatorless(id) is { } sep)
        {
            return new(LookalikeKind.SeparatorSwap, sep, $"same letters as '{sep}' with different separators");
        }

        if (popular.BySkeleton(id) is { } glyph)
        {
            return new(LookalikeKind.Homoglyph, glyph, $"visually identical to '{glyph}' (look-alike characters)");
        }

        if (popular.BySortedSegments(id) is { } reordered)
        {
            return new(LookalikeKind.Reordered, reordered, $"the segments of '{reordered}' in a different order");
        }

        if (FindTypo(id) is { } typo)
        {
            return typo;
        }

        if (FindPrefixTrick(id) is { } prefix)
        {
            return prefix;
        }

        if (FindDecorated(id) is { } decorated)
        {
            return decorated;
        }

        return null;
    }

    /// <summary>Popular ids closest to <paramref name="id"/>, for "did you mean" suggestions.</summary>
    public IReadOnlyList<string> Nearest(string id, int count = 3)
    {
        var lower = id.ToLowerInvariant();
        var budget = Math.Max(2, lower.Length / 3);
        return popular.Ids
            .Select((candidate, rank) => (candidate, rank, distance: NameSimilarity.Distance(lower, candidate, budget)))
            .Where(x => x.distance <= budget)
            .OrderBy(x => x.distance)
            .ThenBy(x => x.rank)
            .Take(count)
            .Select(x => x.candidate)
            .ToList();
    }

    private LookalikeMatch? FindTypo(string id)
    {
        var max = MaxTypoDistance(id.Length);
        if (max == 0)
        {
            return null;
        }
        string? best = null;
        var bestDistance = int.MaxValue;
        foreach (var candidate in popular.Ids)
        {
            if (Math.Min(candidate.Length, id.Length) < 5)
            {
                continue;
            }
            var distance = NameSimilarity.Distance(id, candidate, max);
            if (distance > 0 && distance <= max && distance < bestDistance && !DiffersOnlyInDigits(id, candidate) && !DiffersOnlyInShortSegment(id, candidate))
            {
                best = candidate;
                bestDistance = distance;
                if (distance == 1)
                {
                    break; // list is popularity-ordered; the first distance-1 hit is the likeliest target
                }
            }
        }
        return best is null
            ? null
            : new(LookalikeKind.Typo, best, $"{bestDistance} edit{(bestDistance == 1 ? "" : "s")} away from '{best}'");
    }

    // One edit only. Two-edit matches between long ids are mostly legitimate siblings
    // (Amazon.Lambda.S3Events / Amazon.Lambda.SQSEvents), and real typosquats rarely need two.
    internal static int MaxTypoDistance(int length) => length < 5 ? 0 : 1;

    // net45 vs net472, win-x86 vs win-x64, Antlr4 vs Antlr: version and platform variants, not typos.
    private static bool DiffersOnlyInDigits(string a, string b) =>
        string.Equals(StripDigits(a), StripDigits(b), StringComparison.OrdinalIgnoreCase);

    // AWSSDK.ECS vs AWSSDK.EC2: short acronyms under one namespace are usually distinct products.
    private static bool DiffersOnlyInShortSegment(string a, string b)
    {
        var sa = a.Split('.');
        var sb = b.Split('.');
        if (sa.Length != sb.Length || sa.Length < 2)
        {
            return false;
        }
        var differing = Enumerable.Range(0, sa.Length).Where(i => !sa[i].Equals(sb[i], StringComparison.OrdinalIgnoreCase)).ToList();
        return differing.Count == 1 && sa[differing[0]].Length <= 3 && sb[differing[0]].Length <= 3;
    }

    private static string StripDigits(string s) => new(s.Where(c => !char.IsAsciiDigit(c)).ToArray());

    private LookalikeMatch? FindPrefixTrick(string id)
    {
        if (Ecosystem == PackageEcosystem.Npm)
        {
            return FindNpmScopeTrick(id);
        }
        if (Ecosystem != PackageEcosystem.NuGet)
        {
            return null;
        }
        var segments = NameSimilarity.Segments(id);
        if (segments.Length == 0)
        {
            return null;
        }
        var first = segments[0];

        foreach (var vendor in PopularPackages.VendorSegments)
        {
            if (first == vendor)
            {
                break;
            }
            // "Microsft.Extensions.Http", "Sytem.Text.Json": a misspelt vendor segment.
            var allowed = vendor.Length >= 9 ? 2 : vendor.Length >= 5 ? 1 : 0;
            if (allowed > 0 && NameSimilarity.Distance(first, vendor, allowed) <= allowed)
            {
                return new(LookalikeKind.PrefixTypo, Capitalize(vendor) + ".", $"'{first}' looks like the vendor prefix '{Capitalize(vendor)}.'");
            }
            if (segments.Length > 0 && NameSimilarity.Skeleton(first) == NameSimilarity.Skeleton(vendor))
            {
                return new(LookalikeKind.PrefixTypo, Capitalize(vendor) + ".", $"'{first}' is visually identical to '{Capitalize(vendor)}'");
            }
            // "MicrosoftExtensions.Logging": vendor glued onto the next word.
            if (first.Length > vendor.Length + 2 && first.StartsWith(vendor, StringComparison.Ordinal) && GlueableVendors.Contains(vendor))
            {
                return new(LookalikeKind.PrefixGlued, Capitalize(vendor) + ".", $"'{first}' glues the vendor prefix '{Capitalize(vendor)}' onto another word");
            }
        }

        // "Microsoft.Extentions.Caching": a misspelt namespace family under a real vendor.
        if (segments.Length >= 2 && PopularPackages.VendorSegments.Contains(first))
        {
            var family = segments[0] + "." + segments[1];
            if (!popular.Families.Contains(family))
            {
                foreach (var known in popular.Families)
                {
                    if (!known.StartsWith(segments[0] + ".", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    var allowed = known.Length >= 14 ? 2 : 1;
                    if (NameSimilarity.Distance(family, known, allowed) <= allowed)
                    {
                        var display = FamilyDisplay(known);
                        return new(LookalikeKind.PrefixTypo, display + ".", $"'{string.Join('.', id.Split('.').Take(2))}' looks like the '{display}' namespace");
                    }
                }
            }
        }
        return null;
    }

    private LookalikeMatch? FindNpmScopeTrick(string id)
    {
        if (!id.StartsWith('@') || !id.Contains('/'))
        {
            return null;
        }
        var slash = id.IndexOf('/');
        var scope = id[..slash].ToLowerInvariant();
        if (PopularPackages.PopularNpmScopes.Contains(scope, StringComparer.OrdinalIgnoreCase))
        {
            return null;
        }
        foreach (var known in PopularPackages.PopularNpmScopes)
        {
            var allowed = known.Length >= 8 ? 2 : 1;
            if (NameSimilarity.Distance(scope, known, allowed) <= allowed)
            {
                return new(LookalikeKind.PrefixTypo, known + "/", $"'{scope}' looks like the popular npm scope '{known}/'");
            }
        }
        return null;
    }

    private LookalikeMatch? FindDecorated(string id)
    {
        var segments = NameSimilarity.Segments(id);
        if (segments.Length < 2)
        {
            return null;
        }
        string? Try(IEnumerable<string> rest)
        {
            var joined = rest.ToArray();
            foreach (var sep in Ecosystem == PackageEcosystem.NuGet ? new[] { "." } : new[] { "-", "_", "." })
            {
                var candidate = string.Join(sep, joined);
                if (popular.FindExact(candidate) is { } exact)
                {
                    return exact;
                }
            }
            return null;
        }

        if (Decorations.Contains(segments[^1]) && Try(segments[..^1]) is { } baseFromSuffix)
        {
            return new(LookalikeKind.Decorated, baseFromSuffix, $"'{baseFromSuffix}' with an extra '{segments[^1]}' segment");
        }
        if (Decorations.Contains(segments[0]) && Try(segments[1..]) is { } baseFromPrefix)
        {
            return new(LookalikeKind.Decorated, baseFromPrefix, $"'{baseFromPrefix}' with an extra '{segments[0]}' segment");
        }
        if (Ecosystem == PackageEcosystem.NuGet)
        {
            // "EntityFrameworkCore.SqlServer": a popular id with its vendor prefix dropped.
            foreach (var vendor in GlueableVendors)
            {
                if (Try([vendor, .. segments]) is { } full)
                {
                    return new(LookalikeKind.MissingPrefix, full, $"'{full}' without its '{full[..full.IndexOf('.')]}.' prefix");
                }
            }
        }
        return null;
    }

    private string FamilyDisplay(string family)
    {
        var match = popular.Ids.FirstOrDefault(i => i.StartsWith(family, StringComparison.OrdinalIgnoreCase) && i.Length > family.Length && i[family.Length] == '.');
        return match is null ? family : match[..family.Length];
    }

    private static string Capitalize(string vendor) => vendor switch
    {
        "awssdk" => "AWSSDK",
        "nuget" => "NuGet",
        _ => char.ToUpperInvariant(vendor[0]) + vendor[1..],
    };
}
