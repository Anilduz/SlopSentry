namespace SlopSentry.Cli;

/// <summary>Tiny argument parser: positionals, --flag, --name value, --name=value, and "--" passthrough.</summary>
internal sealed class Arguments
{
    private static readonly HashSet<string> Flags = new(StringComparer.Ordinal)
    {
        "--changed", "--no-cache", "--no-osv", "--check-only", "--help", "-h", "--quiet", "-q",
        "--claude", "--cursor", "--vscode", "--github-action", "--all", "--force",
    };

    private readonly Dictionary<string, string> _options = new(StringComparer.Ordinal);
    private readonly HashSet<string> _flags = new(StringComparer.Ordinal);

    public List<string> Positionals { get; } = [];
    public List<string> Passthrough { get; } = [];

    public static Arguments Parse(IEnumerable<string> args)
    {
        var result = new Arguments();
        var list = args.ToList();
        for (var i = 0; i < list.Count; i++)
        {
            var a = list[i];
            if (a == "--")
            {
                result.Passthrough.AddRange(list.Skip(i + 1));
                break;
            }
            if (a.StartsWith('-') && a.Length > 1)
            {
                var eq = a.IndexOf('=');
                if (eq > 0)
                {
                    result._options[a[..eq]] = a[(eq + 1)..];
                }
                else if (Flags.Contains(a))
                {
                    result._flags.Add(a);
                }
                else if (i + 1 < list.Count)
                {
                    result._options[a] = list[++i];
                }
                else
                {
                    throw new UsageException($"Option {a} needs a value.");
                }
                continue;
            }
            result.Positionals.Add(a);
        }
        return result;
    }

    public bool Has(params string[] names) => names.Any(_flags.Contains);

    public string? Get(params string[] names)
    {
        foreach (var name in names)
        {
            if (_options.TryGetValue(name, out var value))
            {
                return value;
            }
        }
        return null;
    }

    public int GetInt(string name, int fallback) =>
        Get(name) is { } v ? int.TryParse(v, out var n) && n >= 0 ? n : throw new UsageException($"{name} expects a non-negative number.") : fallback;

    public long GetLong(string name, long fallback) =>
        Get(name) is { } v ? long.TryParse(v, out var n) && n >= 0 ? n : throw new UsageException($"{name} expects a non-negative number.") : fallback;

    public IEnumerable<string> OptionNames => _options.Keys.Concat(_flags);
}

internal sealed class UsageException(string message) : Exception(message);
