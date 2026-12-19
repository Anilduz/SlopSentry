using System.Text.RegularExpressions;
using SlopSentry.NuGet;

namespace SlopSentry.Manifests;

public sealed record ManifestReference(string Id, string? Version, string File, int Line)
{
    public PackageQuery ToQuery() =>
        new(Id, VersionUtil.TryGetExact(Version, out var exact) ? exact : null, new SourceLocation(File, Line));
}

/// <summary>
/// Pulls package ids out of project files, Directory.Packages.props, packages.config, and fragments of them
/// (an agent's Edit only shows the changed lines). Regex based on purpose: it tolerates partial XML,
/// and it keeps line numbers for SARIF.
/// </summary>
public static partial class ManifestReader
{
    [GeneratedRegex(@"<!--.*?-->", RegexOptions.Singleline)]
    private static partial Regex CommentRegex();

    [GeneratedRegex(@"<(?<kind>PackageReference|PackageVersion|GlobalPackageReference|PackageDownload)\b(?<attrs>[^>]*)>", RegexOptions.IgnoreCase)]
    private static partial Regex MsBuildItemRegex();

    [GeneratedRegex(@"<package\b(?<attrs>[^>]*)>", RegexOptions.IgnoreCase)]
    private static partial Regex PackagesConfigRegex();

    [GeneratedRegex(@"\b(?<name>Include|Version|VersionOverride|id|version)\s*=\s*(?:""(?<value>[^""]*)""|'(?<value>[^']*)')", RegexOptions.IgnoreCase)]
    private static partial Regex AttributeRegex();

    public static bool IsManifestPath(string path)
    {
        var name = Path.GetFileName(path);
        var ext = Path.GetExtension(path);
        return ext.Equals(".csproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".fsproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".vbproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".props", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".targets", StringComparison.OrdinalIgnoreCase)
            || name.Equals("packages.config", StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<ManifestReference> ReadFile(string path) => Parse(File.ReadAllText(path), path);

    /// <summary>Parses manifest text (a whole file or a fragment). <paramref name="file"/> is only used for locations.</summary>
    public static IReadOnlyList<ManifestReference> Parse(string text, string file = "")
    {
        // Blank out comments but keep their newlines so line numbers stay right.
        var clean = CommentRegex().Replace(text, m => new string(m.Value.Select(c => c == '\n' ? '\n' : ' ').ToArray()));
        var results = new List<ManifestReference>();

        foreach (Match m in MsBuildItemRegex().Matches(clean))
        {
            var attrs = Attributes(m.Groups["attrs"].Value);
            if (!attrs.TryGetValue("Include", out var include))
            {
                continue; // Update= / Remove= items don't add packages
            }
            attrs.TryGetValue("VersionOverride", out var version);
            if (version is null)
            {
                attrs.TryGetValue("Version", out version);
            }
            AddIds(results, include, version, file, LineOf(clean, m.Index));
        }

        foreach (Match m in PackagesConfigRegex().Matches(clean))
        {
            var attrs = Attributes(m.Groups["attrs"].Value);
            if (attrs.TryGetValue("id", out var id))
            {
                attrs.TryGetValue("version", out var version);
                AddIds(results, id, version, file, LineOf(clean, m.Index));
            }
        }
        return results;
    }

    /// <summary>Fills in versions from central package management (PackageVersion items) where references omit them.</summary>
    public static IReadOnlyList<ManifestReference> ApplyCentralVersions(IReadOnlyList<ManifestReference> references, IReadOnlyList<ManifestReference> centralVersions)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pv in centralVersions.Where(c => c.Version is not null))
        {
            map[pv.Id] = pv.Version!;
        }
        return references
            .Select(r => r.Version is null && map.TryGetValue(r.Id, out var v) ? r with { Version = v } : r)
            .ToList();
    }

    private static void AddIds(List<ManifestReference> results, string include, string? version, string file, int line)
    {
        foreach (var raw in include.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.Contains("$(") || raw.Contains("@(") || raw.Contains('*'))
            {
                continue; // computed by MSBuild; can't vet statically
            }
            results.Add(new ManifestReference(raw, string.IsNullOrWhiteSpace(version) ? null : version.Trim(), file, line));
        }
    }

    private static Dictionary<string, string> Attributes(string attrs)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match a in AttributeRegex().Matches(attrs))
        {
            map.TryAdd(a.Groups["name"].Value, a.Groups["value"].Value);
        }
        return map;
    }

    private static int LineOf(string text, int index)
    {
        var line = 1;
        for (var i = 0; i < index && i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                line++;
            }
        }
        return line;
    }
}
