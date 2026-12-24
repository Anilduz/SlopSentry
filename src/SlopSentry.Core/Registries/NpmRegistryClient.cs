using System.Text.Json;
using SlopSentry.NuGet;

namespace SlopSentry.Registries;

/// <summary>
/// Reads package metadata from an npm registry (default <c>https://registry.npmjs.org/</c>) and
/// optional monthly download counts from <c>https://api.npmjs.org/</c>.
/// </summary>
public sealed class NpmRegistryClient : IRegistryClient
{
    private readonly HttpClient _http;
    private readonly SentryOptions _options;
    private readonly IResponseCache? _cache;

    public NpmRegistryClient(HttpClient http, SentryOptions? options = null, IResponseCache? cache = null)
    {
        _http = http;
        _options = options ?? new SentryOptions();
        _cache = cache;
    }

    public PackageEcosystem Ecosystem => PackageEcosystem.Npm;

    public string FeedName => _options.NpmRegistry.Host == "registry.npmjs.org" ? "npmjs.org" : _options.NpmRegistry.Host;

    public async Task<PackageFacts> GetFactsAsync(PackageQuery query, CancellationToken ct = default)
    {
        var encodedId = EncodePackageId(query.Id);
        var registryBase = EnsureTrailingSlash(_options.NpmRegistry.ToString());
        var url = $"{registryBase}{encodedId}";

        var meta = await GetAsync(url, ct).ConfigureAwait(false);
        if (meta.Error is not null)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = meta.Error };
        }
        if (meta.Status == 404 || meta.Body is null)
        {
            return new PackageFacts { Id = query.Id, Exists = false };
        }

        PackageFacts facts;
        try
        {
            facts = ParseRegistryDocument(query, meta.Body);
        }
        catch (JsonException ex)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = $"Invalid JSON from {FeedName}: {ex.Message}" };
        }

        // Monthly downloads from api.npmjs.org (optional, like NuGet search).
        var dlBase = EnsureTrailingSlash(_options.NpmDownloadsApi.ToString());
        var dlUrl = $"{dlBase}downloads/point/last-month/{encodedId}";
        var dl = await GetAsync(dlUrl, ct).ConfigureAwait(false);
        if (dl.Error is null && dl.Status == 200 && dl.Body is not null)
        {
            try
            {
                using var dlDoc = JsonDocument.Parse(dl.Body);
                if (dlDoc.RootElement.TryGetProperty("downloads", out var count) && count.TryGetInt64(out var downloads))
                {
                    facts = facts with { TotalDownloads = downloads };
                }
            }
            catch (JsonException)
            {
                // Keep facts without download count.
            }
        }
        else if (dl.Status != 404)
        {
            facts = facts with { SearchError = dl.Error ?? $"downloads API returned HTTP {dl.Status}" };
        }

        return facts;
    }

    private static PackageFacts ParseRegistryDocument(PackageQuery query, string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var id = root.GetStringOrNull("name") ?? query.Id;
        string? latest = null;
        if (root.TryGetProperty("dist-tags", out var distTags) && distTags.ValueKind == JsonValueKind.Object)
        {
            latest = distTags.GetStringOrNull("latest");
        }

        var versions = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (root.TryGetProperty("versions", out var versionsEl) && versionsEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in versionsEl.EnumerateObject())
            {
                versions[prop.Name] = prop.Value;
            }
        }

        // Unpublished packages on npm sometimes leave a stub document with no versions and a time.unpublished object.
        if (versions.Count == 0)
        {
            return new PackageFacts
            {
                Id = id,
                Exists = false,
            };
        }

        DateTimeOffset? firstPublished = null;
        if (root.TryGetProperty("time", out var timeEl) && timeEl.ValueKind == JsonValueKind.Object)
        {
            if (timeEl.GetStringOrNull("created") is { } createdStr && DateTimeOffset.TryParse(createdStr, out var created))
            {
                firstPublished = created;
            }
            else
            {
                foreach (var prop in timeEl.EnumerateObject())
                {
                    if (prop.Name is "modified" or "unpublished")
                    {
                        continue;
                    }
                    if (prop.Value.ValueKind == JsonValueKind.String
                        && DateTimeOffset.TryParse(prop.Value.GetString(), out var dt)
                        && (firstPublished is null || dt < firstPublished))
                    {
                        firstPublished = dt;
                    }
                }
            }
        }

        var versionExists = true;
        string? resolvedVersion;
        if (query.Version is not null)
        {
            if (versions.ContainsKey(query.Version))
            {
                resolvedVersion = query.Version;
            }
            else
            {
                resolvedVersion = null;
                versionExists = false;
            }
        }
        else
        {
            resolvedVersion = latest ?? versions.Keys.LastOrDefault();
        }

        DeprecationInfo? deprecation = null;
        if (resolvedVersion is not null && versions.TryGetValue(resolvedVersion, out var selectedEl)
            && selectedEl.TryGetProperty("deprecated", out var depEl) && depEl.ValueKind == JsonValueKind.String)
        {
            var msg = depEl.GetString();
            if (!string.IsNullOrWhiteSpace(msg))
            {
                deprecation = new DeprecationInfo(["Deprecated"], msg, null);
            }
        }

        var owners = new List<string>();
        foreach (var m in root.GetArrayOrEmpty("maintainers"))
        {
            if (m.GetStringOrNull("name") is { Length: > 0 } name)
            {
                owners.Add(name);
            }
        }

        return new PackageFacts
        {
            Id = id,
            Exists = true,
            ResolvedVersion = resolvedVersion,
            LatestListedVersion = latest,
            VersionExists = versionExists,
            Listed = true,
            AnyListedVersion = true,
            FirstPublished = firstPublished,
            Owners = owners,
            VersionCount = versions.Count,
            Deprecation = deprecation,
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

    private static string EncodePackageId(string id) =>
        id.StartsWith('@')
            ? "@" + Uri.EscapeDataString(id[1..])
            : Uri.EscapeDataString(id);

    private static string EnsureTrailingSlash(string url) => url.EndsWith('/') ? url : url + "/";

    private sealed record HttpResult(int Status, string? Body, string? Error);
}
