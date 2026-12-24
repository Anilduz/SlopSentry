using System.Text.Json;
using SlopSentry.NuGet;

namespace SlopSentry.Registries;

/// <summary>
/// Reads package metadata from PyPI's JSON API (default <c>https://pypi.org/pypi/{name}/json</c>).
/// Checks existence, requested versions, yanked releases, first-publish age, and known vulnerabilities.
/// </summary>
public sealed class PyPiRegistryClient : IRegistryClient
{
    private readonly HttpClient _http;
    private readonly SentryOptions _options;
    private readonly IResponseCache? _cache;

    public PyPiRegistryClient(HttpClient http, SentryOptions? options = null, IResponseCache? cache = null)
    {
        _http = http;
        _options = options ?? new SentryOptions();
        _cache = cache;
    }

    public PackageEcosystem Ecosystem => PackageEcosystem.PyPi;

    public string FeedName => _options.PyPiBaseUrl.Host == "pypi.org" ? "pypi.org" : _options.PyPiBaseUrl.Host;

    public async Task<PackageFacts> GetFactsAsync(PackageQuery query, CancellationToken ct = default)
    {
        var baseUrl = EnsureTrailingSlash(_options.PyPiBaseUrl.ToString());
        var encoded = Uri.EscapeDataString(NormalizePep503(query.Id));
        var url = $"{baseUrl}pypi/{encoded}/json";

        var meta = await GetAsync(url, ct).ConfigureAwait(false);
        if (meta.Error is not null)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = meta.Error };
        }
        if (meta.Status == 404 || meta.Body is null)
        {
            return new PackageFacts { Id = query.Id, Exists = false };
        }

        try
        {
            return ParsePyPiDocument(query, meta.Body);
        }
        catch (JsonException ex)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = $"Invalid JSON from {FeedName}: {ex.Message}" };
        }
    }

    internal static string NormalizePep503(string name)
    {
        var chars = new List<char>(name.Length);
        var prevDash = false;
        foreach (var raw in name.Trim())
        {
            if (raw is '-' or '_' or '.')
            {
                if (!prevDash)
                {
                    chars.Add('-');
                    prevDash = true;
                }
            }
            else
            {
                chars.Add(char.ToLowerInvariant(raw));
                prevDash = false;
            }
        }
        return new string(chars.ToArray());
    }

    private static PackageFacts ParsePyPiDocument(PackageQuery query, string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var info = root.TryGetProperty("info", out var infoEl) && infoEl.ValueKind == JsonValueKind.Object ? infoEl : default;
        var id = info.ValueKind == JsonValueKind.Object ? info.GetStringOrNull("name") ?? query.Id : query.Id;
        var latestVersion = info.ValueKind == JsonValueKind.Object ? info.GetStringOrNull("version") : null;

        DateTimeOffset? firstPublished = null;
        var versionCount = 0;
        var anyUnYanked = false;
        var versionExists = true;
        bool? selectedListed = null;
        string? resolvedVersion = latestVersion;

        var releaseStatus = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        if (root.TryGetProperty("releases", out var releasesEl) && releasesEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var rel in releasesEl.EnumerateObject())
            {
                if (rel.Value.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }
                versionCount++;
                var fileCount = 0;
                var allYanked = true;
                foreach (var file in rel.Value.EnumerateArray())
                {
                    fileCount++;
                    var yanked = file.TryGetProperty("yanked", out var yEl) && yEl.ValueKind == JsonValueKind.True;
                    if (!yanked)
                    {
                        allYanked = false;
                    }
                    var ts = file.GetStringOrNull("upload_time_iso_8601") ?? file.GetStringOrNull("upload_time");
                    if (ts is not null && DateTimeOffset.TryParse(ts, out var dt) && (firstPublished is null || dt < firstPublished))
                    {
                        firstPublished = dt;
                    }
                }
                var listed = fileCount == 0 || !allYanked;
                releaseStatus[rel.Name] = listed;
                if (listed)
                {
                    anyUnYanked = true;
                }
            }
        }

        if (query.Version is not null)
        {
            if (releaseStatus.TryGetValue(query.Version, out var isListed))
            {
                resolvedVersion = query.Version;
                selectedListed = isListed;
            }
            else if (releaseStatus.Count == 0 && string.Equals(latestVersion, query.Version, StringComparison.OrdinalIgnoreCase))
            {
                resolvedVersion = latestVersion;
                selectedListed = true;
            }
            else
            {
                versionExists = false;
                resolvedVersion = null;
            }
        }
        else if (latestVersion is not null && releaseStatus.TryGetValue(latestVersion, out var latestListed))
        {
            selectedListed = latestListed;
        }

        var owners = new List<string>();
        if (info.ValueKind == JsonValueKind.Object)
        {
            if (info.GetStringOrNull("author") is { Length: > 0 } author)
            {
                owners.Add(author);
            }
            if (info.GetStringOrNull("maintainer") is { Length: > 0 } maintainer && !owners.Contains(maintainer, StringComparer.OrdinalIgnoreCase))
            {
                owners.Add(maintainer);
            }
        }

        var vulnerabilities = new List<VulnerabilityInfo>();
        foreach (var v in root.GetArrayOrEmpty("vulnerabilities"))
        {
            var advisory = v.GetStringOrNull("link") ?? v.GetStringOrNull("id") ?? "";
            var withdrawn = v.GetStringOrNull("withdrawn");
            if (!string.IsNullOrEmpty(withdrawn))
            {
                continue;
            }
            // PyPI vulnerability entries don't always carry numeric CVSS; treat known advisories as moderate (1) unless specified.
            vulnerabilities.Add(new VulnerabilityInfo(advisory, 1));
        }

        return new PackageFacts
        {
            Id = id,
            Exists = true,
            ResolvedVersion = resolvedVersion,
            LatestListedVersion = latestVersion,
            VersionExists = versionExists,
            Listed = selectedListed,
            AnyListedVersion = releaseStatus.Count == 0 || anyUnYanked,
            FirstPublished = firstPublished,
            Owners = owners,
            VersionCount = versionCount,
            Vulnerabilities = vulnerabilities,
        };
    }

    private async Task<HttpResult> GetAsync(string url, CancellationToken ct)
    {
        var cached = _cache?.Get(url);
        if (cached is not null)
        {
            return new HttpResult(cached.StatusCode, cached.Body, null);
        }

        try
        {
            using var response = await _http.GetAsync(url, ct).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (status == 404)
            {
                _cache?.Set(url, new CachedResponse(404, null, _options.Clock.GetUtcNow()));
                return new HttpResult(404, null, null);
            }
            if (!response.IsSuccessStatusCode)
            {
                return new HttpResult(status, null, $"GET {url} returned HTTP {status}");
            }
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            _cache?.Set(url, new CachedResponse(status, body, _options.Clock.GetUtcNow()));
            return new HttpResult(status, body, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return new HttpResult(0, null, $"GET {url} failed: {ex.Message}");
        }
    }

    private static string EnsureTrailingSlash(string url) => url.EndsWith('/') ? url : url + "/";

    private sealed record HttpResult(int Status, string? Body, string? Error);
}
