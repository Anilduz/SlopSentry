using System.Text.Json;
using System.Text.RegularExpressions;
using SlopSentry.Hooks;
using SlopSentry.NuGet;

namespace SlopSentry.Manifests;

public sealed record ManifestReference(
    string Id,
    string? Version,
    string File,
    int Line,
    PackageEcosystem Ecosystem = PackageEcosystem.NuGet)
{
    public PackageQuery ToQuery() =>
        new(
            Id,
            Ecosystem == PackageEcosystem.NuGet
                ? (VersionUtil.TryGetExact(Version, out var exact) ? exact : null)
                : Version,
            new SourceLocation(File, Line),
            Ecosystem);
}

/// <summary>
/// Pulls package ids out of NuGet manifests (.csproj, Directory.Packages.props, packages.config),
/// npm manifests (package.json), and Python manifests (requirements.txt, pyproject.toml), as well as
/// partial edit fragments. Regex/line-based on purpose so partial edits and exact line numbers work.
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

    [GeneratedRegex(@"""(?<name>[^""]+)""\s*:\s*""(?<value>[^""]*)""")]
    private static partial Regex JsonPairRegex();

    [GeneratedRegex(@"^""(?<section>dependencies|devDependencies|peerDependencies|optionalDependencies)""\s*:\s*\{")]
    private static partial Regex PackageJsonSectionRegex();

    [GeneratedRegex(@"""(?<req>[^""]+)""|'(?<req>[^']+)'")]
    private static partial Regex QuotedStringRegex();

    public static bool IsManifestPath(string path)
    {
        var name = Path.GetFileName(path);
        var ext = Path.GetExtension(path);
        return ext.Equals(".csproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".fsproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".vbproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".props", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".targets", StringComparison.OrdinalIgnoreCase)
            || name.Equals("packages.config", StringComparison.OrdinalIgnoreCase)
            || name.Equals("package.json", StringComparison.OrdinalIgnoreCase)
            || IsRequirementsFileName(name)
            || name.Equals("pyproject.toml", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsRequirementsFileName(string fileName) =>
        fileName.Equals("requirements.txt", StringComparison.OrdinalIgnoreCase)
        || (fileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)
            && (fileName.StartsWith("requirements-", StringComparison.OrdinalIgnoreCase)
                || fileName.StartsWith("requirements_", StringComparison.OrdinalIgnoreCase)
                || fileName.EndsWith("-requirements.txt", StringComparison.OrdinalIgnoreCase)));

    public static IReadOnlyList<ManifestReference> ReadFile(string path) => Parse(File.ReadAllText(path), path);

    /// <summary>Parses manifest text (a whole file or a fragment). <paramref name="file"/> determines the parser when known.</summary>
    public static IReadOnlyList<ManifestReference> Parse(string text, string file = "")
    {
        var name = string.IsNullOrEmpty(file) ? "" : Path.GetFileName(file);
        if (name.Equals("package.json", StringComparison.OrdinalIgnoreCase))
        {
            return ParsePackageJson(text, file);
        }
        if (IsRequirementsFileName(name))
        {
            return ParseRequirementsTxt(text, file);
        }
        if (name.Equals("pyproject.toml", StringComparison.OrdinalIgnoreCase))
        {
            return ParsePyProjectToml(text, file);
        }
        return ParseNuGetXml(text, file);
    }

    private static IReadOnlyList<ManifestReference> ParseNuGetXml(string text, string file)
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

    /// <summary>Parses dependencies from a whole package.json (pretty or minified) or a partial JSON edit snippet.</summary>
    public static IReadOnlyList<ManifestReference> ParsePackageJson(string text, string file = "")
    {
        var results = new List<ManifestReference>();
        var lines = text.ReplaceLineEndings("\n").Split('\n');

        // When the input is a valid JSON object (whole package.json, pretty or minified), parse it cleanly with System.Text.Json.
        try
        {
            using var doc = JsonDocument.Parse(text, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var sections = new[] { "dependencies", "devDependencies", "peerDependencies", "optionalDependencies" };
                var foundAnySection = false;
                foreach (var section in sections)
                {
                    if (!doc.RootElement.TryGetProperty(section, out var obj) || obj.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    foundAnySection = true;
                    foreach (var prop in obj.EnumerateObject())
                    {
                        if (prop.Value.ValueKind != JsonValueKind.String)
                        {
                            continue;
                        }
                        var pkg = prop.Name.Trim();
                        var rawVersion = prop.Value.GetString()?.Trim() ?? "";
                        if (ShouldSkipNpmDep(pkg, rawVersion))
                        {
                            continue;
                        }
                        var exact = CommandParser.IsExactSemver(rawVersion) ? rawVersion : null;
                        var lineNo = FindJsonKeyLine(lines, pkg);
                        results.Add(new ManifestReference(pkg, exact, file, lineNo, PackageEcosystem.Npm));
                    }
                }
                if (foundAnySection)
                {
                    return results;
                }
            }
        }
        catch (JsonException)
        {
            // Partial edit fragment (e.g. a few lines from an Edit tool call); fall back to regex scanning below.
        }

        var hasSections = lines.Any(l => PackageJsonSectionRegex().IsMatch(l.Trim()));
        var inDepSection = !hasSections;
        var depth = 0;

        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].Trim();
            if (hasSections)
            {
                if (!inDepSection)
                {
                    if (PackageJsonSectionRegex().IsMatch(trimmed))
                    {
                        inDepSection = true;
                        depth = trimmed.Count(c => c == '{') - trimmed.Count(c => c == '}');
                        if (depth <= 0)
                        {
                            inDepSection = false;
                        }
                    }
                    continue;
                }

                depth += trimmed.Count(c => c == '{') - trimmed.Count(c => c == '}');
                if (depth <= 0)
                {
                    inDepSection = false;
                }
            }

            foreach (Match match in JsonPairRegex().Matches(trimmed))
            {
                var pkg = match.Groups["name"].Value.Trim();
                var rawVersion = match.Groups["value"].Value.Trim();
                if (ShouldSkipNpmDep(pkg, rawVersion))
                {
                    continue;
                }
                var exact = CommandParser.IsExactSemver(rawVersion) ? rawVersion : null;
                results.Add(new ManifestReference(pkg, exact, file, i + 1, PackageEcosystem.Npm));
            }
        }
        return results;
    }

    private static bool ShouldSkipNpmDep(string pkg, string rawVersion) =>
        pkg.Length == 0
        || pkg is "name" or "version" or "description" or "main" or "type" or "license" or "author"
        || rawVersion.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("workspace:", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("link:", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("git+", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
        || rawVersion.StartsWith("npm:", StringComparison.OrdinalIgnoreCase);

    private static int FindJsonKeyLine(string[] lines, string key)
    {
        var needle = $"\"{key}\"";
        for (var i = 0; i < lines.Length; i++)
        {
            if (lines[i].Contains(needle, StringComparison.Ordinal))
            {
                return i + 1;
            }
        }
        return 1;
    }

    public static IReadOnlyList<ManifestReference> ParseRequirementsTxt(string text, string file = "")
    {
        var results = new List<ManifestReference>();
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var hash = line.IndexOf('#');
            if (hash >= 0)
            {
                line = line[..hash];
            }
            if (CommandParser.TryParsePyPiRequirement(line, out var id, out var version))
            {
                results.Add(new ManifestReference(id, version, file, i + 1, PackageEcosystem.PyPi));
            }
        }
        return results;
    }

    public static IReadOnlyList<ManifestReference> ParsePyProjectToml(string text, string file = "")
    {
        var results = new List<ManifestReference>();
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        var section = "";
        var inArray = false;

        for (var i = 0; i < lines.Length; i++)
        {
            var line = StripTomlComment(lines[i]).Trim();
            if (line.Length == 0)
            {
                continue;
            }
            if (line.StartsWith('[') && line.EndsWith(']') && !inArray)
            {
                section = line.Trim('[', ']').Trim().ToLowerInvariant();
                continue;
            }

            if (section is "project" or "project.optional-dependencies" or "dependency-groups")
            {
                if (!inArray)
                {
                    var eq = line.IndexOf('=');
                    if (eq <= 0)
                    {
                        continue;
                    }
                    var key = line[..eq].Trim().ToLowerInvariant();
                    if (section == "project" && key != "dependencies")
                    {
                        continue;
                    }
                    var rhs = line[(eq + 1)..].Trim();
                    if (rhs.StartsWith('['))
                    {
                        ExtractPyPiStrings(rhs, file, i + 1, results);
                        inArray = !rhs.Contains(']');
                    }
                }
                else
                {
                    ExtractPyPiStrings(line, file, i + 1, results);
                    if (line.Contains(']'))
                    {
                        inArray = false;
                    }
                }
            }
            else if (section is "tool.poetry.dependencies" or "tool.poetry.dev-dependencies"
                     || section.StartsWith("tool.poetry.group.", StringComparison.Ordinal))
            {
                var eq = line.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }
                var pkg = line[..eq].Trim().Trim('"', '\'');
                if (pkg.Equals("python", StringComparison.OrdinalIgnoreCase) || pkg.Length == 0)
                {
                    continue;
                }
                var rhs = line[(eq + 1)..].Trim();
                if (rhs.Contains("path =", StringComparison.OrdinalIgnoreCase)
                    || rhs.Contains("git =", StringComparison.OrdinalIgnoreCase)
                    || rhs.Contains("url =", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                string? exact = null;
                if (rhs.StartsWith('"') && rhs.EndsWith('"') && rhs.Length > 2)
                {
                    var v = rhs[1..^1].Trim();
                    if (CommandParser.IsExactSemver(v))
                    {
                        exact = v;
                    }
                }
                results.Add(new ManifestReference(pkg, exact, file, i + 1, PackageEcosystem.PyPi));
            }
        }
        return results;
    }

    private static void ExtractPyPiStrings(string line, string file, int lineNo, List<ManifestReference> results)
    {
        foreach (Match m in QuotedStringRegex().Matches(line))
        {
            var raw = m.Groups["req"].Value;
            if (CommandParser.TryParsePyPiRequirement(raw, out var id, out var version))
            {
                results.Add(new ManifestReference(id, version, file, lineNo, PackageEcosystem.PyPi));
            }
        }
    }

    private static string StripTomlComment(string line)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '\'' && !inDouble)
            {
                inSingle = !inSingle;
            }
            else if (c == '"' && !inSingle && (i == 0 || line[i - 1] != '\\'))
            {
                inDouble = !inDouble;
            }
            else if (c == '#' && !inSingle && !inDouble)
            {
                return line[..i];
            }
        }
        return line;
    }

    /// <summary>Fills in versions from central package management (PackageVersion items) where references omit them.</summary>
    public static IReadOnlyList<ManifestReference> ApplyCentralVersions(IReadOnlyList<ManifestReference> references, IReadOnlyList<ManifestReference> centralVersions)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pv in centralVersions.Where(c => c.Version is not null && c.Ecosystem == PackageEcosystem.NuGet))
        {
            map[pv.Id] = pv.Version!;
        }
        return references
            .Select(r => r.Ecosystem == PackageEcosystem.NuGet && r.Version is null && map.TryGetValue(r.Id, out var v) ? r with { Version = v } : r)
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
