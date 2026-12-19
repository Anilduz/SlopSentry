using System.Text;

namespace SlopSentry.Hooks;

/// <summary>A package install that a shell command would perform.</summary>
public sealed record InstallIntent(string Id, string? Version, string Via);

/// <summary>
/// Recognizes package installs inside shell command lines (bash or PowerShell), including chains like
/// <c>cd src &amp;&amp; dotnet add package Foo</c> and wrappers like <c>bash -c "..."</c>.
/// </summary>
public static class CommandParser
{
    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "sh", "zsh", "dash", "cmd", "pwsh", "powershell",
    };

    private static readonly HashSet<string> Prefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "sudo", "command", "exec", "time", "nohup", "call", "env", "xargs",
    };

    // dotnet options whose next token is a value, so it can't be the package id.
    private static readonly HashSet<string> ValueOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "-v", "--version", "-f", "--framework", "-s", "--source", "--package-directory", "--project", "--tool-path",
        "--configfile", "--add-source", "-a", "--arch", "--verbosity", "-o", "--output", "-outputdirectory",
        "-source", "-configfile", "-framework", "-packagesdirectory", "-solutiondirectory", "-projectname",
        "-version", "-verbosity", "--manifest-file", "--group",
    };

    public static IReadOnlyList<InstallIntent> Parse(string commandLine)
    {
        var intents = new List<InstallIntent>();
        foreach (var command in SplitCommands(commandLine))
        {
            Inspect(command, intents, depth: 0);
        }
        return intents;
    }

    private static void Inspect(List<string> tokens, List<InstallIntent> intents, int depth)
    {
        var i = 0;
        while (i < tokens.Count && (Prefixes.Contains(tokens[i]) || IsEnvAssignment(tokens[i]) || tokens[i] == "&"))
        {
            i++;
        }
        if (i >= tokens.Count)
        {
            return;
        }

        var exe = ExeName(tokens[i]);
        var args = tokens.Skip(i + 1).ToList();

        if (Shells.Contains(exe) && depth < 3)
        {
            var flag = args.FindIndex(a => a is "-c" or "/c" or "/C" or "-lc" or "-Command" or "-command" or "-C");
            if (flag >= 0 && flag + 1 < args.Count)
            {
                foreach (var inner in SplitCommands(string.Join(' ', args.Skip(flag + 1))))
                {
                    Inspect(inner, intents, depth + 1);
                }
            }
            return;
        }

        switch (exe)
        {
            case "dotnet":
                InspectDotnet(args, intents);
                break;
            case "dnx":
                // .NET 10 one-shot tool execution downloads the package from the feed.
                AddFirstPositional(args, 0, "dnx", intents);
                break;
            case "nuget":
                if (args.Count > 0 && args[0].Equals("install", StringComparison.OrdinalIgnoreCase))
                {
                    AddFirstPositional(args, 1, "nuget install", intents, skip: id => id.EndsWith(".config", StringComparison.OrdinalIgnoreCase));
                }
                break;
            case "install-package":
                InspectInstallPackage(args, intents);
                break;
            case "paket":
                if (args.Count > 0 && args[0].Equals("add", StringComparison.OrdinalIgnoreCase))
                {
                    AddFirstPositional(args, 1, "paket add", intents);
                }
                break;
        }
    }

    private static void InspectDotnet(List<string> args, List<InstallIntent> intents)
    {
        if (args.Count == 0)
        {
            return;
        }
        var verb = args[0].ToLowerInvariant();

        // dotnet add [<PROJECT>] package <ID>
        if (verb == "add")
        {
            var pkg = args.FindIndex(1, a => a.Equals("package", StringComparison.OrdinalIgnoreCase));
            if (pkg > 0 && pkg <= 2)
            {
                AddFirstPositional(args, pkg + 1, "dotnet add package", intents, shortVIsVersion: true);
            }
            return;
        }

        // dotnet package add <ID>  (.NET 10 noun-first form)
        if (verb == "package" && args.Count > 1 && args[1].Equals("add", StringComparison.OrdinalIgnoreCase))
        {
            AddFirstPositional(args, 2, "dotnet package add", intents, shortVIsVersion: true);
            return;
        }

        // dotnet tool install|update|exec <ID>
        if (verb == "tool" && args.Count > 1 && args[1].ToLowerInvariant() is "install" or "update" or "exec")
        {
            AddFirstPositional(args, 2, $"dotnet tool {args[1].ToLowerInvariant()}", intents);
        }
    }

    private static void InspectInstallPackage(List<string> args, List<InstallIntent> intents)
    {
        string? id = null, version = null;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.Equals("-Id", StringComparison.OrdinalIgnoreCase) || a.Equals("-Name", StringComparison.OrdinalIgnoreCase))
            {
                id = i + 1 < args.Count ? args[++i] : null;
            }
            else if (a.Equals("-Version", StringComparison.OrdinalIgnoreCase) || a.Equals("-RequiredVersion", StringComparison.OrdinalIgnoreCase))
            {
                version = i + 1 < args.Count ? args[++i] : null;
            }
            else if (a.StartsWith('-'))
            {
                if (ValueOptions.Contains(a) || a.Equals("-ProjectName", StringComparison.OrdinalIgnoreCase) || a.Equals("-Source", StringComparison.OrdinalIgnoreCase))
                {
                    i++;
                }
            }
            else
            {
                id ??= a;
            }
        }
        if (id is not null && !id.Contains('$'))
        {
            intents.Add(new InstallIntent(id, version, "Install-Package"));
        }
    }

    private static void AddFirstPositional(List<string> args, int start, string via, List<InstallIntent> intents,
        Func<string, bool>? skip = null, bool shortVIsVersion = false)
    {
        string? id = null, version = null;
        for (var i = start; i < args.Count; i++)
        {
            var a = args[i];
            if (a.StartsWith('-'))
            {
                var eq = a.IndexOf('=');
                var name = eq > 0 ? a[..eq] : a;
                // "-v" means --version for `dotnet add package` but --verbosity for `dotnet tool`.
                var isVersion = name.Equals("--version", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("-Version", StringComparison.OrdinalIgnoreCase)
                    || (name == "-v" && shortVIsVersion);
                if (eq > 0)
                {
                    if (isVersion)
                    {
                        version = a[(eq + 1)..];
                    }
                    continue;
                }
                if (ValueOptions.Contains(name) && i + 1 < args.Count)
                {
                    if (isVersion)
                    {
                        version = args[i + 1];
                    }
                    i++;
                }
                continue;
            }
            id ??= a;
        }

        if (id is null || id.Contains('$') || id.Contains('%') || (skip?.Invoke(id) ?? false))
        {
            return;
        }
        var at = id.IndexOf('@');
        if (at > 0)
        {
            version ??= id[(at + 1)..];
            id = id[..at];
        }
        intents.Add(new InstallIntent(id, string.IsNullOrWhiteSpace(version) ? null : version, via));
    }

    private static string ExeName(string token)
    {
        var name = token.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }
        return name.ToLowerInvariant();
    }

    private static bool IsEnvAssignment(string token)
    {
        var eq = token.IndexOf('=');
        return eq > 0 && token[..eq].All(c => char.IsAsciiLetterOrDigit(c) || c == '_') && !token.StartsWith('-');
    }

    /// <summary>Tokenizes a command line and splits it into simple commands at ;, &amp;&amp;, ||, |, &amp; and newlines.</summary>
    internal static List<List<string>> SplitCommands(string commandLine)
    {
        var commands = new List<List<string>>();
        var current = new List<string>();
        var token = new StringBuilder();
        var inToken = false;

        void EndToken()
        {
            if (inToken)
            {
                current.Add(token.ToString());
                token.Clear();
                inToken = false;
            }
        }

        void EndCommand()
        {
            EndToken();
            if (current.Count > 0)
            {
                commands.Add(current);
                current = [];
            }
        }

        for (var i = 0; i < commandLine.Length; i++)
        {
            var c = commandLine[i];
            switch (c)
            {
                case '\'' or '"':
                {
                    var close = commandLine.IndexOf(c, i + 1);
                    if (close < 0)
                    {
                        close = commandLine.Length;
                    }
                    token.Append(commandLine, i + 1, close - i - 1);
                    inToken = true;
                    i = close;
                    break;
                }
                case '\\' when i + 1 < commandLine.Length && commandLine[i + 1] == '\n':
                    i++; // line continuation
                    break;
                case '`' when i + 1 < commandLine.Length && commandLine[i + 1] is '\n' or '\r':
                    i++; // PowerShell line continuation
                    break;
                case ';' or '\n' or '|' or '&' or '(' or ')':
                    EndCommand();
                    break;
                case ' ' or '\t' or '\r':
                    EndToken();
                    break;
                default:
                    token.Append(c);
                    inToken = true;
                    break;
            }
        }
        EndCommand();
        return commands;
    }
}
