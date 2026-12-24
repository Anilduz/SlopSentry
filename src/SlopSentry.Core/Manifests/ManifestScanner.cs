using System.Diagnostics;

namespace SlopSentry.Manifests;

/// <summary>Finds manifests under a directory and, optionally, keeps only packages that a git ref doesn't have yet.</summary>
public static class ManifestScanner
{
    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "bin", "obj", ".git", ".vs", ".idea", "node_modules", "packages", "TestResults",
        ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build",
    };

    public static IReadOnlyList<string> FindManifests(string root)
    {
        if (File.Exists(root))
        {
            return [Path.GetFullPath(root)];
        }
        var found = new List<string>();
        var pending = new Stack<string>();
        pending.Push(Path.GetFullPath(root));
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            IEnumerable<string> files, subdirs;
            try
            {
                files = Directory.EnumerateFiles(dir);
                subdirs = Directory.EnumerateDirectories(dir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }
            found.AddRange(files.Where(IsScannedManifest));
            foreach (var sub in subdirs)
            {
                if (!SkippedDirectories.Contains(Path.GetFileName(sub)))
                {
                    pending.Push(sub);
                }
            }
        }
        found.Sort(StringComparer.Ordinal);
        return found;
    }

    /// <summary>Project files and dependency manifests across NuGet, npm, and PyPI.</summary>
    public static bool IsScannedManifest(string path)
    {
        var name = Path.GetFileName(path);
        var ext = Path.GetExtension(path);
        return ext.Equals(".csproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".fsproj", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".vbproj", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Directory.Build.props", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Directory.Build.targets", StringComparison.OrdinalIgnoreCase)
            || name.Equals("packages.config", StringComparison.OrdinalIgnoreCase)
            || name.Equals("package.json", StringComparison.OrdinalIgnoreCase)
            || ManifestReader.IsRequirementsFileName(name)
            || name.Equals("pyproject.toml", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Reads every manifest and resolves central package versions.</summary>
    public static IReadOnlyList<ManifestReference> Scan(string root)
    {
        var all = FindManifests(root).SelectMany(ManifestReader.ReadFile).ToList();
        var central = all.Where(r => r.File.EndsWith("Directory.Packages.props", StringComparison.OrdinalIgnoreCase)).ToList();
        return ManifestReader.ApplyCentralVersions(all, central);
    }

    /// <summary>
    /// Keeps only references whose package id does not appear in any manifest at <paramref name="baseRef"/>.
    /// Files that don't exist at that ref count as entirely new.
    /// </summary>
    public static IReadOnlyList<ManifestReference> OnlyNew(IReadOnlyList<ManifestReference> references, string root, string baseRef = "HEAD")
    {
        var workDir = Directory.Exists(root) ? root : Path.GetDirectoryName(Path.GetFullPath(root))!;
        var top = Git(workDir, "rev-parse", "--show-toplevel")?.Trim()
            ?? throw new InvalidOperationException($"'{root}' is not inside a git repository (needed for --changed).");

        var tracked = Git(top, "ls-tree", "-r", "--name-only", baseRef)
            ?? throw new InvalidOperationException($"git ref '{baseRef}' not found.");
        var baseIds = new HashSet<(PackageEcosystem, string)>();
        foreach (var path in tracked.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!IsScannedManifest(path))
            {
                continue;
            }
            var content = Git(top, "show", $"{baseRef}:{path}");
            if (content is null)
            {
                continue;
            }
            foreach (var r in ManifestReader.Parse(content, path))
            {
                baseIds.Add((r.Ecosystem, r.Id.ToLowerInvariant()));
            }
        }
        return references.Where(r => !baseIds.Contains((r.Ecosystem, r.Id.ToLowerInvariant()))).ToList();
    }

    private static string? Git(string workDir, params string[] args)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = workDir,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }
        try
        {
            using var process = Process.Start(psi);
            if (process is null)
            {
                return null;
            }
            var stdout = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            process.WaitForExit();
            return process.ExitCode == 0 ? stdout.Result : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new InvalidOperationException("git is not installed or not on PATH (needed for --changed).");
        }
    }
}
