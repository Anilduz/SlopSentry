using System.Globalization;
using System.Text;

namespace SlopSentry.Heuristics;

/// <summary>String helpers for comparing package ids.</summary>
public static class NameSimilarity
{
    /// <summary>
    /// Optimal string alignment distance (Levenshtein plus adjacent transpositions), case-insensitive.
    /// Stops early and returns <paramref name="max"/> + 1 once the distance is known to exceed it.
    /// </summary>
    public static int Distance(string a, string b, int max = int.MaxValue)
    {
        a = a.ToLowerInvariant();
        b = b.ToLowerInvariant();
        if (Math.Abs(a.Length - b.Length) > max)
        {
            return max == int.MaxValue ? max : max + 1;
        }

        var prevPrev = new int[b.Length + 1];
        var prev = new int[b.Length + 1];
        var current = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++)
        {
            prev[j] = j;
        }

        for (var i = 1; i <= a.Length; i++)
        {
            current[0] = i;
            var rowMin = current[0];
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                var value = Math.Min(Math.Min(prev[j] + 1, current[j - 1] + 1), prev[j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                {
                    value = Math.Min(value, prevPrev[j - 2] + 1);
                }
                current[j] = value;
                rowMin = Math.Min(rowMin, value);
            }
            if (rowMin > max)
            {
                return max + 1;
            }
            (prevPrev, prev, current) = (prev, current, prevPrev);
        }
        return prev[b.Length];
    }

    /// <summary>Lower-cased id without the separators NuGet allows ('.', '-', '_').</summary>
    public static string StripSeparators(string id)
    {
        var sb = new StringBuilder(id.Length);
        foreach (var c in id)
        {
            if (c is not ('.' or '-' or '_'))
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }
        return sb.ToString();
    }

    private static readonly Dictionary<char, char> Confusables = new()
    {
        // Cyrillic
        ['а'] = 'a', ['в'] = 'b', ['е'] = 'e', ['ё'] = 'e', ['к'] = 'k', ['м'] = 'm', ['н'] = 'h', ['о'] = 'o',
        ['р'] = 'p', ['с'] = 'c', ['т'] = 't', ['у'] = 'y', ['х'] = 'x', ['ѕ'] = 's', ['і'] = 'i', ['ї'] = 'i',
        ['ј'] = 'j', ['ԁ'] = 'd', ['ԛ'] = 'q', ['ԝ'] = 'w', ['һ'] = 'h', ['ӏ'] = 'l',
        // Greek
        ['α'] = 'a', ['β'] = 'b', ['ε'] = 'e', ['η'] = 'n', ['ι'] = 'i', ['κ'] = 'k', ['ν'] = 'v', ['ο'] = 'o',
        ['ρ'] = 'p', ['τ'] = 't', ['υ'] = 'u', ['χ'] = 'x', ['ω'] = 'w',
        // Latin look-alikes and digits
        ['ı'] = 'i', ['ɡ'] = 'g', ['ʟ'] = 'l', ['ℓ'] = 'l', ['0'] = 'o', ['1'] = 'l', ['3'] = 'e', ['5'] = 's',
        ['|'] = 'l', ['!'] = 'l',
    };

    /// <summary>
    /// A "visual skeleton" of an id: lower-case, diacritics and separators removed, confusable letters folded
    /// (Cyrillic о → o, digit 0 → o, 1/i → l, rn → m, vv → w, cl → d). Two ids with the same skeleton look alike.
    /// </summary>
    public static string Skeleton(string id)
    {
        var decomposed = id.Normalize(NormalizationForm.FormKD);
        var sb = new StringBuilder(decomposed.Length);
        foreach (var raw in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(raw) == UnicodeCategory.NonSpacingMark)
            {
                continue;
            }
            if (raw is '.' or '-' or '_' or ' ')
            {
                continue;
            }
            var c = char.ToLowerInvariant(raw);
            if (Confusables.TryGetValue(c, out var mapped))
            {
                c = mapped;
            }
            sb.Append(c == 'i' ? 'l' : c);
        }
        return sb.ToString().Replace("rn", "m").Replace("vv", "w").Replace("cl", "d");
    }

    public static bool IsAscii(string id) => id.All(char.IsAscii);

    /// <summary>NuGet's id grammar: word characters separated by single '.', '-' or '_', at most 100 chars, ASCII only.</summary>
    public static bool IsValidPackageId(string id) => IsValidPackageId(id, PackageEcosystem.NuGet);

    /// <summary>Validates a package identifier according to the target ecosystem's naming rules (ASCII-only).</summary>
    public static bool IsValidPackageId(string id, PackageEcosystem ecosystem) => ecosystem switch
    {
        PackageEcosystem.Npm => IsValidNpmPackageId(id),
        PackageEcosystem.PyPi => IsValidPyPiPackageId(id),
        _ => IsValidNuGetPackageId(id),
    };

    private static bool IsValidNuGetPackageId(string id)
    {
        if (id.Length is 0 or > 100 || !IsAscii(id))
        {
            return false;
        }
        var previousWasSeparator = true;
        foreach (var c in id)
        {
            var separator = c is '.' or '-';
            if (separator)
            {
                if (previousWasSeparator)
                {
                    return false;
                }
            }
            else if (!(char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return false;
            }
            previousWasSeparator = separator;
        }
        return !previousWasSeparator;
    }

    private static bool IsValidNpmPackageId(string id)
    {
        if (id.Length is 0 or > 214 || !IsAscii(id))
        {
            return false;
        }
        if (id[0] == '@')
        {
            var slash = id.IndexOf('/');
            if (slash <= 1 || slash == id.Length - 1 || id.IndexOf('/', slash + 1) >= 0)
            {
                return false;
            }
            return IsValidNpmSegment(id[1..slash]) && IsValidNpmSegment(id[(slash + 1)..]);
        }
        return !id.Contains('/') && IsValidNpmSegment(id);
    }

    private static bool IsValidNpmSegment(string segment)
    {
        if (segment.Length == 0 || segment[0] is '.' or '_')
        {
            return false;
        }
        foreach (var c in segment)
        {
            if (!(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '-' or '_' or '.' or '~'))
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsValidPyPiPackageId(string id)
    {
        if (id.Length is 0 or > 100 || !IsAscii(id))
        {
            return false;
        }
        if (!char.IsAsciiLetterOrDigit(id[0]) || !char.IsAsciiLetterOrDigit(id[^1]))
        {
            return false;
        }
        foreach (var c in id)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            {
                return false;
            }
        }
        return true;
    }

    public static string[] Segments(string id) =>
        id.ToLowerInvariant().Split(['.', '-', '_', '/', '@'], StringSplitOptions.RemoveEmptyEntries);
}
