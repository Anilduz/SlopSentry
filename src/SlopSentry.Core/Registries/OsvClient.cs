using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SlopSentry.NuGet;

namespace SlopSentry.Registries;

/// <summary>
/// Queries Google's free, unauthenticated OSV.dev API (<c>https://api.osv.dev/v1/query</c>)
/// for known vulnerabilities (GHSA / CVE / PYSEC) across NuGet, npm, and PyPI.
/// Failures are best-effort so offline runs or blocked hosts never break vetting.
/// </summary>
public sealed class OsvClient
{
    private readonly HttpClient _http;
    private readonly SentryOptions _options;
    private readonly IResponseCache? _cache;

    public OsvClient(HttpClient http, SentryOptions? options = null, IResponseCache? cache = null)
    {
        _http = http;
        _options = options ?? new SentryOptions();
        _cache = cache;
    }

    public async Task<IReadOnlyList<VulnerabilityInfo>> QueryAsync(
        PackageEcosystem ecosystem,
        string packageId,
        string? version,
        CancellationToken ct = default)
    {
        if (!_options.EnableOsvLookup || string.IsNullOrWhiteSpace(version))
        {
            return [];
        }

        var osvEcosystem = ecosystem switch
        {
            PackageEcosystem.Npm => "npm",
            PackageEcosystem.PyPi => "PyPI",
            _ => "NuGet",
        };

        var url = EnsureTrailingSlash(_options.OsvApiBaseUrl.ToString()) + "v1/query";
        var cacheKey = $"{url}?eco={osvEcosystem}&pkg={packageId.ToLowerInvariant()}&ver={version}";

        string? body;
        var cached = _cache?.Get(cacheKey);
        if (cached is not null)
        {
            if (cached.StatusCode != 200 || cached.Body is null)
            {
                return [];
            }
            body = cached.Body;
        }
        else
        {
            var payload = new JsonObject
            {
                ["version"] = version,
                ["package"] = new JsonObject
                {
                    ["name"] = packageId,
                    ["ecosystem"] = osvEcosystem,
                },
            }.ToJsonString();

            try
            {
                using var content = new StringContent(payload, Encoding.UTF8, "application/json");
                using var response = await _http.PostAsync(url, content, ct).ConfigureAwait(false);
                var status = (int)response.StatusCode;
                if (!response.IsSuccessStatusCode)
                {
                    if (status == 404)
                    {
                        _cache?.Set(cacheKey, new CachedResponse(404, null, _options.Clock.GetUtcNow()));
                    }
                    return [];
                }
                body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _cache?.Set(cacheKey, new CachedResponse(status, body, _options.Clock.GetUtcNow()));
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                return [];
            }
        }

        return ParseVulnerabilities(body);
    }

    internal static IReadOnlyList<VulnerabilityInfo> ParseVulnerabilities(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("vulns", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var list = new List<VulnerabilityInfo>();
            foreach (var v in vulns.EnumerateArray())
            {
                if (v.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(v.GetStringOrNull("withdrawn")))
                {
                    continue;
                }

                var id = v.GetStringOrNull("id") ?? "";
                var advisoryUrl = PickAdvisoryUrl(v, id);
                var severity = ParseSeverity(v);
                list.Add(new VulnerabilityInfo(advisoryUrl, severity));
            }
            return list;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string PickAdvisoryUrl(JsonElement vuln, string id)
    {
        foreach (var r in vuln.GetArrayOrEmpty("references"))
        {
            if (string.Equals(r.GetStringOrNull("type"), "ADVISORY", StringComparison.OrdinalIgnoreCase)
                && r.GetStringOrNull("url") is { Length: > 0 } adv)
            {
                return adv;
            }
        }
        return string.IsNullOrEmpty(id) ? "https://osv.dev" : $"https://osv.dev/vulnerability/{id}";
    }

    private static int ParseSeverity(JsonElement vuln)
    {
        if (vuln.TryGetProperty("database_specific", out var dbSpec) && dbSpec.ValueKind == JsonValueKind.Object)
        {
            var level = dbSpec.GetStringOrNull("severity")?.ToUpperInvariant();
            switch (level)
            {
                case "LOW": return 0;
                case "MODERATE" or "MEDIUM": return 1;
                case "HIGH": return 2;
                case "CRITICAL": return 3;
            }
        }
        return 1; // default moderate when advisory exists without qualitative rating
    }

    private static string EnsureTrailingSlash(string url) => url.EndsWith('/') ? url : url + "/";
}
