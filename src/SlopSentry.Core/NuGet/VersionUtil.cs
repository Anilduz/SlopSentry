namespace SlopSentry.NuGet;

/// <summary>Minimal NuGet version normalization, enough to match "1.0" with "1.0.0" and "1.0.0.0".</summary>
public static class VersionUtil
{
    public static string Normalize(string version)
    {
        var v = version.Trim();
        var plus = v.IndexOf('+');
        if (plus >= 0)
        {
            v = v[..plus];
        }
        string? prerelease = null;
        var dash = v.IndexOf('-');
        if (dash >= 0)
        {
            prerelease = v[(dash + 1)..];
            v = v[..dash];
        }

        var parts = v.Split('.');
        if (parts.Length is < 1 or > 4 || !parts.All(p => p.Length > 0 && p.All(char.IsAsciiDigit)))
        {
            return version.Trim(); // not a plain version (range, MSBuild property, ...): leave as is
        }
        var numbers = parts.Select(p => p.TrimStart('0') is { Length: > 0 } t ? t : "0").ToList();
        while (numbers.Count < 3)
        {
            numbers.Add("0");
        }
        if (numbers.Count == 4 && numbers[3] == "0")
        {
            numbers.RemoveAt(3);
        }
        var core = string.Join('.', numbers);
        return prerelease is null ? core : core + "-" + prerelease;
    }

    public static bool IsPrerelease(string version)
    {
        var plus = version.IndexOf('+');
        return (plus >= 0 ? version[..plus] : version).Contains('-');
    }

    /// <summary>True for a single exact version like 1.2.3 or [1.2.3]; false for ranges, wildcards and MSBuild properties.</summary>
    public static bool TryGetExact(string? value, out string version)
    {
        version = "";
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }
        var v = value.Trim();
        if (v.StartsWith('[') && v.EndsWith(']') && !v.Contains(','))
        {
            v = v[1..^1].Trim();
        }
        if (v.Length == 0 || v.Contains('$') || v.Contains('*') || v.Contains(',') || v.Contains('(') || v.Contains('[') || v.Contains(' '))
        {
            return false;
        }
        if (!char.IsAsciiDigit(v[0]))
        {
            return false;
        }
        version = v;
        return true;
    }
}
