using System.Text.RegularExpressions;

namespace SlopSentry;

/// <summary>
/// Package ids that are trusted without checks: internal packages from private feeds, or vetted exceptions.
/// File format, one entry per line:
/// <code>
/// # comment
/// Contoso.*                 # glob, case-insensitive
/// Some.Package              # exact id
/// Other.Package@1.2.3       # only this version
/// </code>
/// </summary>
public sealed class Allowlist
{
    public const string DefaultFileName = ".slopsentry-allow";

    private readonly List<(Regex Pattern, string? Version, string Raw)> _entries = [];

    public static Allowlist Empty { get; } = new([]);

    public Allowlist(IEnumerable<string> lines)
    {
        foreach (var line in lines)
        {
            var text = line;
            var hash = text.IndexOf('#');
            if (hash >= 0)
            {
                text = text[..hash];
            }
            text = text.Trim();
            if (text.Length == 0)
            {
                continue;
            }
            string? version = null;
            var at = text.IndexOf('@');
            if (at > 0)
            {
                version = text[(at + 1)..].Trim();
                text = text[..at].Trim();
            }
            var regex = "^" + Regex.Escape(text).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            _entries.Add((new Regex(regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), version, line.Trim()));
        }
    }

    public int Count => _entries.Count;

    public static Allowlist Load(string path) => new(File.ReadAllLines(path));

    /// <summary>Walks up from <paramref name="startDirectory"/> looking for <see cref="DefaultFileName"/>.</summary>
    public static string? Discover(string startDirectory)
    {
        for (var dir = new DirectoryInfo(startDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, DefaultFileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }
            if (Directory.Exists(Path.Combine(dir.FullName, ".git")))
            {
                break; // don't wander outside the repository
            }
        }
        return null;
    }

    public bool IsAllowed(string id, string? version = null) =>
        _entries.Any(e => e.Pattern.IsMatch(id)
            && (e.Version is null || (version is not null && string.Equals(
                NuGet.VersionUtil.Normalize(e.Version), NuGet.VersionUtil.Normalize(version), StringComparison.OrdinalIgnoreCase))));
}
