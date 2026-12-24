using System.Net;
using System.Text.Json;

namespace SlopSentry.NuGet;

/// <summary>
/// Reads the handful of NuGet v3 resources SlopSentry needs: the service index, the flat container
/// (package base address), registration (metadata, deprecation, vulnerabilities) and search
/// (download counts, verified prefix, owners). All HTTP goes through the injected <see cref="HttpClient"/>,
/// so tests can swap in a handler that serves recorded fixtures.
/// </summary>
public sealed class NuGetFeedClient : IRegistryClient
{
    private readonly HttpClient _http;
    private readonly SentryOptions _options;
    private readonly IResponseCache? _cache;
    private readonly SemaphoreSlim _indexLock = new(1, 1);
    private FeedEndpoints? _endpoints;

    public NuGetFeedClient(HttpClient http, SentryOptions? options = null, IResponseCache? cache = null)
    {
        _http = http;
        _options = options ?? new SentryOptions();
        _cache = cache;
    }

    public PackageEcosystem Ecosystem => PackageEcosystem.NuGet;

    public string FeedName => _options.ServiceIndex.Host == "api.nuget.org" ? "nuget.org" : _options.ServiceIndex.Host;

    public static HttpClient CreateDefaultHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        var version = typeof(NuGetFeedClient).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"SlopSentry/{version} (+https://github.com/Anilduz/SlopSentry)");
        return http;
    }

    public async Task<PackageFacts> GetFactsAsync(PackageQuery query, CancellationToken ct = default)
    {
        FeedEndpoints endpoints;
        try
        {
            endpoints = await GetEndpointsAsync(ct).ConfigureAwait(false);
        }
        catch (FeedException ex)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = ex.Message };
        }

        var lowerId = query.Id.ToLowerInvariant();

        // 1. Flat container: cheapest existence check, and it lists unlisted versions too.
        var flat = await GetAsync($"{endpoints.PackageBaseAddress}{lowerId}/index.json", ct).ConfigureAwait(false);
        if (flat.Error is not null)
        {
            return new PackageFacts { Id = query.Id, Exists = false, LookupError = flat.Error };
        }
        if (flat.Status == 404)
        {
            return new PackageFacts { Id = query.Id, Exists = false };
        }

        // 2. Registration: per-version metadata.
        var registration = await GetRegistrationLeavesAsync(endpoints.RegistrationsBaseUrl, lowerId, ct).ConfigureAwait(false);
        if (registration.Error is not null)
        {
            return new PackageFacts { Id = query.Id, Exists = true, LookupError = registration.Error };
        }

        var leaves = registration.Leaves;
        var facts = BuildFacts(query, leaves);

        // 3. Search: downloads, verified prefix, owners. Optional; some networks block the search host.
        if (endpoints.SearchQueryService is not null)
        {
            var url = $"{endpoints.SearchQueryService}?q=packageid:{Uri.EscapeDataString(query.Id)}&prerelease=true&semVerLevel=2.0.0&take=5";
            var search = await GetAsync(url, ct).ConfigureAwait(false);
            if (search.Error is null && search.Status == 200 && search.Body is not null)
            {
                facts = ApplySearch(facts, search.Body);
            }
            else
            {
                facts = facts with { SearchError = search.Error ?? $"search returned HTTP {search.Status}" };
            }
        }
        return facts;
    }

    private PackageFacts BuildFacts(PackageQuery query, IReadOnlyList<RegistrationLeaf> leaves)
    {
        var realDates = leaves.Select(l => l.Published).Where(d => d.Year > 1900).ToList();
        DateTimeOffset? firstPublished = realDates.Count > 0 ? realDates.Min() : null;

        var listed = leaves.Where(l => l.Listed).ToList();
        var latestListed = listed.LastOrDefault(l => !VersionUtil.IsPrerelease(l.Version))
            ?? (_options.IncludePrerelease ? listed.LastOrDefault() : null);

        RegistrationLeaf? selected;
        var versionExists = true;
        if (query.Version is not null)
        {
            var wanted = VersionUtil.Normalize(query.Version);
            selected = leaves.FirstOrDefault(l => string.Equals(VersionUtil.Normalize(l.Version), wanted, StringComparison.OrdinalIgnoreCase));
            versionExists = selected is not null;
        }
        else
        {
            selected = latestListed ?? leaves.LastOrDefault();
        }

        return new PackageFacts
        {
            Id = leaves.FirstOrDefault()?.Id ?? query.Id,
            Exists = leaves.Count > 0,
            ResolvedVersion = selected?.Version,
            LatestListedVersion = latestListed?.Version,
            VersionExists = versionExists,
            Listed = selected?.Listed,
            AnyListedVersion = leaves.Any(l => l.Listed),
            FirstPublished = firstPublished,
            VersionCount = leaves.Count,
            Deprecation = selected?.Deprecation,
            Vulnerabilities = selected?.Vulnerabilities ?? [],
        };
    }

    private static PackageFacts ApplySearch(PackageFacts facts, string body)
    {
        using var doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
        {
            return facts;
        }
        foreach (var item in data.EnumerateArray())
        {
            if (!string.Equals(item.GetStringOrNull("id"), facts.Id, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var owners = new List<string>();
            if (item.TryGetProperty("owners", out var ownersEl))
            {
                if (ownersEl.ValueKind == JsonValueKind.Array)
                {
                    owners.AddRange(ownersEl.EnumerateArray().Select(o => o.GetString()).OfType<string>());
                }
                else if (ownersEl.ValueKind == JsonValueKind.String)
                {
                    owners.Add(ownersEl.GetString()!);
                }
            }
            return facts with
            {
                TotalDownloads = item.TryGetProperty("totalDownloads", out var dl) && dl.TryGetInt64(out var d) ? d : null,
                Verified = item.TryGetProperty("verified", out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null,
                Owners = owners,
            };
        }
        return facts;
    }

    private async Task<(IReadOnlyList<RegistrationLeaf> Leaves, string? Error)> GetRegistrationLeavesAsync(
        string baseUrl, string lowerId, CancellationToken ct)
    {
        var index = await GetAsync($"{baseUrl}{lowerId}/index.json", ct).ConfigureAwait(false);
        if (index.Error is not null)
        {
            return ([], index.Error);
        }
        if (index.Status == 404 || index.Body is null)
        {
            return ([], null);
        }

        var leaves = new List<RegistrationLeaf>();
        using var doc = JsonDocument.Parse(index.Body);
        foreach (var page in doc.RootElement.GetArrayOrEmpty("items"))
        {
            if (page.TryGetProperty("items", out var inline) && inline.ValueKind == JsonValueKind.Array)
            {
                leaves.AddRange(inline.EnumerateArray().Select(RegistrationLeaf.Parse).OfType<RegistrationLeaf>());
                continue;
            }

            // Packages with many versions keep pages out of line.
            var pageUrl = page.GetStringOrNull("@id");
            if (pageUrl is null)
            {
                continue;
            }
            var pageResponse = await GetAsync(pageUrl, ct).ConfigureAwait(false);
            if (pageResponse.Error is not null || pageResponse.Body is null)
            {
                return ([], pageResponse.Error ?? $"registration page returned HTTP {pageResponse.Status}");
            }
            using var pageDoc = JsonDocument.Parse(pageResponse.Body);
            leaves.AddRange(pageDoc.RootElement.GetArrayOrEmpty("items").Select(RegistrationLeaf.Parse).OfType<RegistrationLeaf>());
        }
        return (leaves, null);
    }

    private async Task<FeedEndpoints> GetEndpointsAsync(CancellationToken ct)
    {
        if (_endpoints is not null)
        {
            return _endpoints;
        }
        await _indexLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_endpoints is not null)
            {
                return _endpoints;
            }
            var response = await GetAsync(_options.ServiceIndex.ToString(), ct).ConfigureAwait(false);
            if (response.Error is not null || response.Status != 200 || response.Body is null)
            {
                throw new FeedException($"Could not read service index {_options.ServiceIndex}: {response.Error ?? "HTTP " + response.Status}");
            }
            _endpoints = FeedEndpoints.Parse(response.Body)
                ?? throw new FeedException($"Service index {_options.ServiceIndex} lacks the registration or package base address resources.");
            return _endpoints;
        }
        finally
        {
            _indexLock.Release();
        }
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

    private sealed record HttpResult(int Status, string? Body, string? Error);

    private sealed class FeedException(string message) : Exception(message);
}

internal sealed record FeedEndpoints(string RegistrationsBaseUrl, string PackageBaseAddress, string? SearchQueryService)
{
    public static FeedEndpoints? Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var resources = doc.RootElement.GetArrayOrEmpty("resources")
            .Select(r => (Type: r.GetStringOrNull("@type") ?? "", Id: r.GetStringOrNull("@id") ?? ""))
            .Where(r => r.Id.Length > 0)
            .ToList();

        string? Pick(params string[] types) =>
            types.Select(t => resources.FirstOrDefault(r => r.Type == t).Id).FirstOrDefault(id => !string.IsNullOrEmpty(id));

        // Prefer the SemVer 2.0 registration hive so packages that only ship SemVer 2 versions are not "missing".
        var registration = Pick("RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/Versioned", "RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.0.0-rc", "RegistrationsBaseUrl");
        var flat = Pick("PackageBaseAddress/3.0.0");
        var search = Pick("SearchQueryService/3.5.0", "SearchQueryService/3.0.0-rc", "SearchQueryService");
        if (registration is null || flat is null)
        {
            return null;
        }
        return new FeedEndpoints(WithSlash(registration), WithSlash(flat), search);
    }

    private static string WithSlash(string url) => url.EndsWith('/') ? url : url + "/";
}

internal sealed record RegistrationLeaf(
    string Id,
    string Version,
    DateTimeOffset Published,
    bool Listed,
    DeprecationInfo? Deprecation,
    IReadOnlyList<VulnerabilityInfo> Vulnerabilities)
{
    public static RegistrationLeaf? Parse(JsonElement leaf)
    {
        if (!leaf.TryGetProperty("catalogEntry", out var entry) || entry.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        var id = entry.GetStringOrNull("id");
        var version = entry.GetStringOrNull("version");
        if (id is null || version is null)
        {
            return null;
        }
        var published = DateTimeOffset.TryParse(entry.GetStringOrNull("published"), out var p) ? p : DateTimeOffset.MinValue;
        // "listed" is often omitted; registration marks unlisted versions with published = 1900-01-01.
        var listed = entry.TryGetProperty("listed", out var l) && l.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? l.GetBoolean()
            : published.Year > 1900;

        DeprecationInfo? deprecation = null;
        if (entry.TryGetProperty("deprecation", out var dep) && dep.ValueKind == JsonValueKind.Object)
        {
            var reasons = dep.GetArrayOrEmpty("reasons").Select(r => r.GetString()).OfType<string>().ToList();
            string? alternate = null;
            if (dep.TryGetProperty("alternatePackage", out var alt) && alt.ValueKind == JsonValueKind.Object)
            {
                alternate = alt.GetStringOrNull("id");
            }
            deprecation = new DeprecationInfo(reasons, dep.GetStringOrNull("message"), alternate);
        }

        var vulnerabilities = entry.GetArrayOrEmpty("vulnerabilities")
            .Select(v => new VulnerabilityInfo(
                v.GetStringOrNull("advisoryUrl") ?? "",
                int.TryParse(v.GetStringOrNull("severity"), out var s) ? s : -1))
            .ToList();

        return new RegistrationLeaf(id, version, published, listed, deprecation, vulnerabilities);
    }
}

internal static class JsonExtensions
{
    public static string? GetStringOrNull(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static IEnumerable<JsonElement> GetArrayOrEmpty(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray()
            : [];
}
