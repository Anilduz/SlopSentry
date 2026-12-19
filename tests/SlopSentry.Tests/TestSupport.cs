using System.Collections.Concurrent;
using System.Net;
using SlopSentry.NuGet;

namespace SlopSentry.Tests;

/// <summary>
/// Serves recorded responses from the Fixtures folder: a URL maps to Fixtures/{host}/{path}. Search queries
/// (?q=packageid:X) map to Fixtures/{host}/query/{x}.json. Anything missing is a 404, like the real feed.
/// </summary>
public sealed class FixtureHandler : HttpMessageHandler
{
    private readonly string _root = Path.Combine(AppContext.BaseDirectory, "Fixtures");

    public ConcurrentQueue<string> Requests { get; } = new();

    /// <summary>Hosts that behave as if a proxy refused the connection.</summary>
    public HashSet<string> UnreachableHosts { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>URL substrings that return HTTP 500.</summary>
    public List<string> FailingUrls { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri!;
        Requests.Enqueue(uri.ToString());

        if (UnreachableHosts.Contains(uri.Host))
        {
            throw new HttpRequestException($"The proxy tunnel request to {uri.Host} failed with status code '403'.");
        }
        if (FailingUrls.Any(f => uri.ToString().Contains(f, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
        }

        var relative = uri.AbsolutePath.TrimStart('/');
        if (relative == "query")
        {
            var q = System.Web.HttpUtility.ParseQueryString(uri.Query)["q"] ?? "";
            relative = $"query/{q.Replace("packageid:", "", StringComparison.OrdinalIgnoreCase).ToLowerInvariant()}.json";
        }
        var path = Path.Combine(_root, uri.Host, relative.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(path))
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(File.ReadAllText(path), System.Text.Encoding.UTF8, "application/json"),
        });
    }
}

public sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Shared builders. The fixture clock is 2026-12-01, which the synthetic fixture dates are relative to.</summary>
public static class TestHost
{
    public static readonly DateTimeOffset Today = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    public static SentryOptions Options(Func<SentryOptions, SentryOptions>? configure = null)
    {
        var options = new SentryOptions { Clock = new FixedClock(Today) };
        return configure is null ? options : configure(options);
    }

    public static (PackageAnalyzer Analyzer, FixtureHandler Handler) Analyzer(
        SentryOptions? options = null, Allowlist? allowlist = null, IResponseCache? cache = null, FixtureHandler? handler = null)
    {
        handler ??= new FixtureHandler();
        options ??= Options();
        var client = new NuGetFeedClient(new HttpClient(handler), options, cache);
        return (new PackageAnalyzer(client, options, allowlist), handler);
    }

    public static async Task<PackageReport> CheckAsync(string id, string? version = null, SentryOptions? options = null)
    {
        var (analyzer, _) = Analyzer(options);
        return await analyzer.AnalyzeAsync(new PackageQuery(id, version));
    }

    public static string TempDirectory()
    {
        var dir = Path.Combine(Path.GetTempPath(), "slopsentry-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}
