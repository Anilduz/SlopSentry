using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SlopSentry.NuGet;

public sealed record CachedResponse(int StatusCode, string? Body, DateTimeOffset FetchedAt);

public interface IResponseCache
{
    CachedResponse? Get(string url);
    void Set(string url, CachedResponse response);
}

/// <summary>
/// Caches feed responses (including 404s) as small JSON files keyed by a hash of the URL.
/// Entries older than the TTL are ignored and overwritten on the next fetch.
/// </summary>
public sealed class DiskResponseCache : IResponseCache
{
    private readonly string _directory;
    private readonly TimeSpan _ttl;
    private readonly TimeProvider _clock;

    public DiskResponseCache(string directory, TimeSpan ttl, TimeProvider? clock = null)
    {
        _directory = directory;
        _ttl = ttl;
        _clock = clock ?? TimeProvider.System;
    }

    public static string DefaultDirectory
    {
        get
        {
            var xdg = Environment.GetEnvironmentVariable("XDG_CACHE_HOME");
            var root = !string.IsNullOrEmpty(xdg)
                ? xdg
                : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create);
            if (string.IsNullOrEmpty(root))
            {
                root = Path.GetTempPath();
            }
            return Path.Combine(root, "slopsentry", "http-cache");
        }
    }

    public CachedResponse? Get(string url)
    {
        var path = PathFor(url);
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }
            var entry = JsonSerializer.Deserialize(File.ReadAllText(path), CacheJsonContext.Default.CacheEntry);
            if (entry is null || entry.Url != url || _clock.GetUtcNow() - entry.FetchedAt > _ttl)
            {
                return null;
            }
            return new CachedResponse(entry.Status, entry.Body, entry.FetchedAt);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null; // a corrupt or locked cache entry is just a cache miss
        }
    }

    public void Set(string url, CachedResponse response)
    {
        try
        {
            var entry = new CacheEntry(url, response.StatusCode, response.FetchedAt, response.Body);
            var path = PathFor(url);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(entry, CacheJsonContext.Default.CacheEntry));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Caching is best effort. Parallel builds may race on the same entry; that's fine.
        }
    }

    private string PathFor(string url)
    {
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(url)));
        return Path.Combine(_directory, hash[..2], hash + ".json");
    }

    internal sealed record CacheEntry(string Url, int Status, DateTimeOffset FetchedAt, string? Body);
}

[System.Text.Json.Serialization.JsonSerializable(typeof(DiskResponseCache.CacheEntry))]
internal sealed partial class CacheJsonContext : System.Text.Json.Serialization.JsonSerializerContext;
