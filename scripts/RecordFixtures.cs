// Records trimmed copies of real nuget.org responses into tests/SlopSentry.Tests/Fixtures so the test suite
// runs offline against the real schema. Synthetic fixtures (packages that don't exist, search responses)
// are written by hand and left alone.
//
//   dotnet run scripts/RecordFixtures.cs
//
// Each registration is trimmed to a few versions and to the catalog fields SlopSentry reads.
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

var root = Path.GetFullPath(Path.Combine(AppContext.GetData("EntryPointFileDirectoryPath") as string ?? ".",
    "..", "tests", "SlopSentry.Tests", "Fixtures"));

// id -> versions to keep in addition to the newest few
var packages = new Dictionary<string, string[]>
{
    ["newtonsoft.json"] = ["13.0.1", "12.0.3", "13.0.3", "13.0.4"],
    ["windowsazure.storage"] = [],
    ["system.text.encodings.web"] = ["4.5.0", "4.7.2"],
};

using var http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All });
http.DefaultRequestHeaders.UserAgent.ParseAdd("slopsentry-fixture-recorder/1.0");

foreach (var (id, keep) in packages)
{
    var flatUrl = $"https://api.nuget.org/v3-flatcontainer/{id}/index.json";
    await SaveAsync(flatUrl, await http.GetStringAsync(flatUrl));

    var indexUrl = $"https://api.nuget.org/v3/registration5-gz-semver2/{id}/index.json";
    var index = JsonNode.Parse(await http.GetStringAsync(indexUrl))!;
    var pages = index["items"]!.AsArray();
    for (var p = 0; p < pages.Count; p++)
    {
        var page = pages[p]!;
        var isLast = p == pages.Count - 1;
        if (page["items"] is JsonArray inline)
        {
            page["items"] = Trim(inline, keep, isLast);
            continue;
        }
        // Out-of-line page: record it separately at the URL the index points to.
        var pageUrl = page["@id"]!.GetValue<string>();
        var pageDoc = JsonNode.Parse(await http.GetStringAsync(pageUrl))!;
        pageDoc["items"] = Trim(pageDoc["items"]!.AsArray(), keep, isLast);
        await SaveAsync(pageUrl, pageDoc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }
    await SaveAsync(indexUrl, index.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"recorded {id}");
}

static JsonArray Trim(JsonArray leaves, string[] keep, bool isLastPage)
{
    var kept = new JsonArray();
    var list = leaves.ToList();
    for (var i = 0; i < list.Count; i++)
    {
        var entry = list[i]!["catalogEntry"]!;
        var version = entry["version"]!.GetValue<string>();
        var newest = isLastPage && i >= list.Count - 3;
        if (!newest && !keep.Contains(version, StringComparer.OrdinalIgnoreCase) && i != 0)
        {
            continue; // keep the first (oldest) leaf of each page so the first-published date stays real
        }
        var slim = new JsonObject
        {
            ["@id"] = list[i]!["@id"]?.DeepClone(),
            ["catalogEntry"] = new JsonObject
            {
                ["id"] = entry["id"]?.DeepClone(),
                ["version"] = entry["version"]?.DeepClone(),
                ["published"] = entry["published"]?.DeepClone(),
                ["listed"] = entry["listed"]?.DeepClone(),
                ["deprecation"] = entry["deprecation"]?.DeepClone(),
                ["vulnerabilities"] = entry["vulnerabilities"]?.DeepClone(),
            },
        };
        foreach (var key in slim["catalogEntry"]!.AsObject().Where(kv => kv.Value is null).Select(kv => kv.Key).ToList())
        {
            slim["catalogEntry"]!.AsObject().Remove(key);
        }
        kept.Add((JsonNode)slim);
    }
    return kept;
}

async Task SaveAsync(string url, string body)
{
    var uri = new Uri(url);
    var path = Path.Combine(root, uri.Host, uri.AbsolutePath.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    await File.WriteAllTextAsync(path, body);
}
