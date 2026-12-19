// Regenerates src/SlopSentry.Core/Data/top-packages.txt: the most downloaded package ids on nuget.org.
//
//   dotnet run scripts/UpdateTopPackages.cs            # top 1000
//   dotnet run scripts/UpdateTopPackages.cs -- 1500    # custom count
//
// It asks the v3 search service first (the documented API). If that host is unreachable
// (some corporate proxies only allow api.nuget.org / www.nuget.org) it falls back to the
// www.nuget.org gallery listing sorted by total downloads. The legacy V2 OData feed is not used:
// it caps DownloadCount at int.MaxValue, so the top few hundred packages tie and paging drops some.
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

var count = args.Length > 0 && int.TryParse(args[0], out var n) ? n : 1000;
var output = Path.GetFullPath(Path.Combine(AppContext.GetData("EntryPointFileDirectoryPath") as string ?? ".",
    "..", "src", "SlopSentry.Core", "Data", "top-packages.txt"));

using var http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All })
{
    Timeout = TimeSpan.FromSeconds(60),
};
http.DefaultRequestHeaders.UserAgent.ParseAdd("slopsentry-top-packages/1.0");

List<string> ids;
string source;
try
{
    ids = await FromV3SearchAsync(http, count);
    source = "nuget.org v3 search (sorted by totalDownloads)";
}
catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
{
    Console.Error.WriteLine($"v3 search unavailable ({ex.Message}); falling back to the gallery listing.");
    ids = await FromGalleryAsync(http, count);
    source = "www.nuget.org gallery (sortBy=totalDownloads-desc)";
}

// nuget.org leaves many heavily used packages out of its default search listing
// (Microsoft.NET.Test.Sdk, Microsoft.EntityFrameworkCore.SqlServer, Microsoft.Extensions.Options, ...).
// Pull them back in from three places: the gallery's 6-week statistics page, the dependencies of the
// most popular packages, and the hand-kept scripts/seed-packages.txt. Every extra id is confirmed (and
// its casing taken) from the registration API.
var seedFile = Path.Combine(AppContext.GetData("EntryPointFileDirectoryPath") as string ?? ".", "seed-packages.txt");
var seeds = File.Exists(seedFile)
    ? File.ReadAllLines(seedFile).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList()
    : [];
var statsIds = await FromStatsPageAsync(http);
var resolved = await ResolveAsync(http, ids.Take(300).Concat(statsIds).Concat(seeds).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
var known = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
var extra = resolved.Ids.Concat(resolved.Dependencies)
    .Where(known.Add)
    .Order(StringComparer.OrdinalIgnoreCase)
    .ToList();

var lines = new List<string>
{
    $"# Top {ids.Count} nuget.org package ids by total downloads, then {extra.Count} widely used ids that default",
    "# search hides (gallery stats page, dependencies of the top 300, scripts/seed-packages.txt).",
    $"# Source: {source}. Generated {DateTime.UtcNow:yyyy-MM-dd} by scripts/UpdateTopPackages.cs.",
    "# Used for lookalike detection only; being on this list is not an endorsement.",
};
lines.AddRange(ids);
lines.Add("# widely used ids hidden from default search");
lines.AddRange(extra);
Directory.CreateDirectory(Path.GetDirectoryName(output)!);
await File.WriteAllLinesAsync(output, lines);
Console.WriteLine($"Wrote {ids.Count + extra.Count} ids to {output}");

static async Task<List<string>> FromV3SearchAsync(HttpClient http, int count)
{
    // The gallery search endpoint accepts sortBy; the plain /query endpoint orders by relevance,
    // which for an empty query is dominated by downloads anyway.
    var result = new List<string>();
    for (var skip = 0; result.Count < count; skip += 1000)
    {
        var take = Math.Min(1000, count - result.Count);
        var url = $"https://azuresearch-usnc.nuget.org/query?q=&skip={skip}&take={take}&prerelease=false&semVerLevel=2.0.0&sortBy=totalDownloads-desc";
        using var doc = JsonDocument.Parse(await http.GetStringAsync(url));
        var page = doc.RootElement.GetProperty("data").EnumerateArray().Select(e => e.GetProperty("id").GetString()!).ToList();
        if (page.Count == 0) break;
        result.AddRange(page);
    }
    return Distinct(result, count);
}

static async Task<List<string>> FromGalleryAsync(HttpClient http, int count)
{
    var idPattern = new Regex("data-click-source=\"PackageId\"\\s+data-package-id=\"([^\"]+)\"");
    var result = new List<string>();
    for (var page = 1; result.Distinct(StringComparer.OrdinalIgnoreCase).Count() < count; page++)
    {
        var html = await http.GetStringAsync($"https://www.nuget.org/packages?q=&sortBy=totalDownloads-desc&prerel=true&page={page}");
        var ids = idPattern.Matches(html).Select(m => m.Groups[1].Value).ToList();
        if (ids.Count == 0) break;
        result.AddRange(ids);
        await Task.Delay(200); // be polite to the gallery
    }
    return Distinct(result, count);
}

static async Task<List<string>> FromStatsPageAsync(HttpClient http)
{
    try
    {
        var html = await http.GetStringAsync("https://www.nuget.org/stats/packages");
        return Regex.Matches(html, "/stats/packages/([^?\"/]+)\\?groupby=Version")
            .Select(m => Uri.UnescapeDataString(m.Groups[1].Value))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
    catch (HttpRequestException ex)
    {
        Console.Error.WriteLine($"  stats page unavailable: {ex.Message}");
        return [];
    }
}

// Confirms each id exists (taking its real casing) and collects the dependencies of its latest version.
static async Task<(List<string> Ids, HashSet<string> Dependencies)> ResolveAsync(HttpClient http, List<string> ids)
{
    var found = new List<string>();
    var dependencies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    await Parallel.ForEachAsync(ids, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (id, ct) =>
    {
        try
        {
            var url = $"https://api.nuget.org/v3/registration5-gz-semver2/{id.ToLowerInvariant()}/index.json";
            using var index = JsonDocument.Parse(await http.GetStringAsync(url, ct));
            var lastPage = index.RootElement.GetProperty("items").EnumerateArray().Last();
            JsonDocument? page = null;
            if (!lastPage.TryGetProperty("items", out var leaves))
            {
                page = JsonDocument.Parse(await http.GetStringAsync(lastPage.GetProperty("@id").GetString()!, ct));
                leaves = page.RootElement.GetProperty("items");
            }
            var entry = leaves.EnumerateArray().Last().GetProperty("catalogEntry");
            lock (found) found.Add(entry.GetProperty("id").GetString()!);
            if (entry.TryGetProperty("dependencyGroups", out var groups))
            {
                foreach (var group in groups.EnumerateArray())
                {
                    if (!group.TryGetProperty("dependencies", out var deps)) continue;
                    foreach (var dep in deps.EnumerateArray())
                    {
                        lock (dependencies) dependencies.Add(dep.GetProperty("id").GetString()!);
                    }
                }
            }
            page?.Dispose();
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            Console.Error.WriteLine($"  skipped {id}: {ex.Message}");
        }
    });
    return (found, dependencies);
}

static List<string> Distinct(IEnumerable<string> ids, int count) =>
    ids.Distinct(StringComparer.OrdinalIgnoreCase).Take(count).ToList();
