using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

public class IdPRegistryCacheTests : IDisposable
{
    private const string RegistryUrl = "https://registry.test/idps";

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, false);
    }

    private sealed class ManualTime : TimeProvider
    {
        private DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => now;

        public void Advance(TimeSpan time) => now += time;
    }

    private sealed class SlowHandler(string json) : HttpMessageHandler
    {
        private int requests;

        public int Requests => requests;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref requests);
            await Task.Delay(100, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        }
    }

    private sealed class HangingHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return null;
        }
    }

    private readonly string directory = Path.Combine(Path.GetTempPath(), "spid-cache-tests-" + Guid.NewGuid().ToString("N"));
    private readonly ManualTime time = new();
    private readonly IDataProtectionProvider dataProtection = new EphemeralDataProtectionProvider();

    private IdPRegistryCache NewCache(IDataProtectionProvider keys = null) => new(null, time, keys ?? dataProtection);

    public void Dispose()
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, true);
        }
        GC.SuppressFinalize(this);
    }

    private static string Registry(params string[] codes)
        => "[" + string.Join(",", codes.Select(code => $$"""
            {"entity_id":"https://{{code}}/","code":"{{code}}","organization_name":"{{code}}","organization_display_name":"{{code}}",
             "signing_certificate_x509":["AAAA"],
             "single_sign_on_service":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST","Location":"https://{{code}}/sso"}],
             "single_logout_service":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect","Location":"https://{{code}}/slo"}]}
            """)) + "]";

    private SpidOptions Options(IdPRegistryCache cache, string url = RegistryUrl, string file = null) => new()
    {
        RegistryCache = cache,
        IdPRegistryURL = url,
        IdpMetadataCacheFilePath = file,
    };

    private static async Task<List<string>> Names(SpidOptions options, HttpMessageHandler handler)
        => (await options.GetIdentityProviders(new Factory(handler))).Select(p => p.Name).ToList();

    [Fact]
    public async Task Options_created_for_each_request_share_the_same_download()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a", "b") };
        var cache = NewCache();

        for (var i = 0; i < 4; i++)
        {
            // An IOptionsSnapshot gives a new instance of the options to every request
            Assert.Equal(["a", "b"], await Names(Options(cache), handler));
        }

        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task Snapshot_and_monitor_of_the_options_use_the_same_cache()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddAuthentication().AddSpid(o =>
        {
            o.IdPRegistryURL = RegistryUrl;
            o.SignInScheme = "cookie";
        });
        services.AddHttpClient(nameof(SpidOptions)).ConfigurePrimaryHttpMessageHandler(() => handler);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        for (var i = 0; i < 3; i++)
        {
            using var scope = provider.CreateScope();
            var snapshot = scope.ServiceProvider.GetRequiredService<IOptionsSnapshot<SpidOptions>>().Value;
            Assert.Single(await snapshot.GetIdentityProviders(factory));
        }
        var monitored = provider.GetRequiredService<IOptionsMonitor<SpidOptions>>().Get(SpidDefaults.AuthenticationScheme);
        Assert.Single(await monitored.GetIdentityProviders(factory));

        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task Different_registries_do_not_share_the_providers()
    {
        var first = new FakeRegistryHandler { Json = Registry("a") };
        var second = new FakeRegistryHandler { Json = Registry("b") };
        var cache = NewCache();

        Assert.Equal(["a"], await Names(Options(cache, "https://one.test/"), first));
        Assert.Equal(["b"], await Names(Options(cache, "https://two.test/"), second));
        Assert.Equal(["a"], await Names(Options(cache, "https://one.test/"), first));

        Assert.Equal(1, first.Requests);
        Assert.Equal(1, second.Requests);
    }

    [Fact]
    public async Task Concurrent_requests_download_the_registry_once()
    {
        var handler = new SlowHandler(Registry("a"));
        var cache = NewCache();

        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Names(Options(cache), handler)));

        Assert.All(results, r => Assert.Equal(["a"], r));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task Registry_is_downloaded_again_when_the_cache_expires()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        var options = Options(cache);
        options.IdpMetadataCacheDurationInMinutes = 60;

        await Names(options, handler);
        time.Advance(TimeSpan.FromMinutes(59));
        await Names(options, handler);
        Assert.Equal(1, handler.Requests);

        handler.Json = Registry("a", "b");
        time.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(["a", "b"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Last_valid_list_is_used_when_the_refresh_fails_and_the_retry_is_delayed()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        var options = Options(cache);
        options.IdpMetadataCacheDurationInMinutes = 60;
        await Names(options, handler);

        time.Advance(TimeSpan.FromMinutes(61));
        handler.Status = HttpStatusCode.ServiceUnavailable;
        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);

        // The registry is not asked again before the retry delay, and the last list keeps being used
        time.Advance(IdPRegistryCache.RetryDelay / 2);
        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);

        time.Advance(IdPRegistryCache.RetryDelay);
        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(3, handler.Requests);

        handler.Status = HttpStatusCode.OK;
        handler.Json = Registry("a", "b");
        time.Advance(IdPRegistryCache.RetryDelay * 2);
        Assert.Equal(["a", "b"], await Names(options, handler));
        Assert.Equal(4, handler.Requests);
    }

    [Fact]
    public async Task Invalid_answer_does_not_replace_the_last_valid_list()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        var options = Options(cache);
        options.IdpMetadataCacheDurationInMinutes = 1;
        await Names(options, handler);

        foreach (var answer in new[] { "[]", "not json", " " })
        {
            time.Advance(TimeSpan.FromMinutes(5));
            handler.Json = answer;
            Assert.Equal(["a"], await Names(options, handler));
        }
    }

    [Fact]
    public async Task Slow_registry_does_not_hold_the_requests_when_a_previous_list_is_available()
    {
        var cache = NewCache();
        var options = Options(cache);
        options.IdpMetadataCacheDurationInMinutes = 1;
        await Names(options, new FakeRegistryHandler { Json = Registry("a") });
        time.Advance(TimeSpan.FromMinutes(5));

        var started = DateTime.UtcNow;
        var names = await Names(options, new HangingHandler());

        Assert.Equal(["a"], names);
        Assert.True(DateTime.UtcNow - started < IdPRegistryCache.RefreshTimeout + TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Registry_down_at_the_first_use_fails_and_is_asked_again_only_after_the_retry_delay()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a"), Status = HttpStatusCode.ServiceUnavailable };
        var cache = NewCache();
        var options = Options(cache);

        await Assert.ThrowsAsync<HttpRequestException>(() => Names(options, handler));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Names(options, handler));
        Assert.Equal(1, handler.Requests);

        handler.Status = HttpStatusCode.OK;
        time.Advance(IdPRegistryCache.RetryDelay + TimeSpan.FromSeconds(1));
        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Empty_registry_at_the_first_use_gives_only_the_configured_providers()
    {
        var handler = new FakeRegistryHandler { Json = "[]" };
        var options = Options(NewCache());
        options.AddIdentityProviders([new IdentityProvider { Name = "configured", EntityId = "https://c/", ProviderType = ProviderType.IdentityProvider }]);

        Assert.Equal(["configured"], await Names(options, handler));
    }

    [Fact]
    public async Task Canceled_request_is_not_counted_as_a_failure()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        var options = Options(cache);
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await options.GetIdentityProviders(new Factory(handler), canceled.Token));

        Assert.Equal(["a"], await Names(options, handler));
    }

    [Fact]
    public async Task Offline_file_is_written_after_a_download()
    {
        var file = Path.Combine(directory, "nested", "idps.json");
        var handler = new FakeRegistryHandler { Json = Registry("a", "b") };

        await Names(Options(NewCache(), file: file), handler);

        var content = await File.ReadAllTextAsync(file);
        Assert.NotEqual(handler.Json, content);
        Assert.DoesNotContain("https://a/", content);
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(file), "*.tmp"));
    }

    [Fact]
    public async Task Offline_file_is_not_written_without_data_protection()
    {
        var file = Path.Combine(directory, "idps.json");
        var cache = new IdPRegistryCache(null, time, null);

        Assert.Equal(["a"], await Names(Options(cache, file: file), new FakeRegistryHandler { Json = Registry("a") }));

        Assert.False(File.Exists(file));
    }

    [Fact]
    public async Task Offline_file_modified_or_written_with_other_keys_is_ignored()
    {
        var file = await WriteOfflineFile(Registry("a"), TimeSpan.Zero);
        var tampered = await File.ReadAllTextAsync(file);
        await File.WriteAllTextAsync(file, tampered.Substring(0, tampered.Length - 6) + (tampered.EndsWith("AAAAAA") ? "BBBBBB" : "AAAAAA"));
        var down = new FakeRegistryHandler { Status = HttpStatusCode.BadGateway };

        await Assert.ThrowsAsync<HttpRequestException>(() => Names(Options(NewCache(), file: file), down));

        // The same content is not accepted by an instance that has other keys
        file = await WriteOfflineFile(Registry("a"), TimeSpan.Zero);
        await Assert.ThrowsAsync<HttpRequestException>(() => Names(Options(NewCache(new EphemeralDataProtectionProvider()), file: file), down));
    }

    private async Task<string> WriteOfflineFile(string json, TimeSpan age)
    {
        // The file is written by an instance of the cache whose clock is in the past, as the previous run of the application would have done
        var past = new ManualTime();
        past.Advance(time.GetUtcNow() - past.GetUtcNow() - age);
        var file = Path.Combine(directory, "idps.json");
        await Names(Options(new IdPRegistryCache(null, past, dataProtection), file: file), new FakeRegistryHandler { Json = json });
        return file;
    }

    [Fact]
    public async Task Recent_offline_file_gives_the_providers_after_a_restart_without_any_download()
    {
        var file = await WriteOfflineFile(Registry("a", "b"), TimeSpan.FromMinutes(10));
        var handler = new FakeRegistryHandler { Json = Registry("c") };
        var options = Options(NewCache(), file: file);

        Assert.Equal(["a", "b"], await Names(options, handler));
        Assert.Equal(["a", "b"], await Names(options, handler));
        Assert.Equal(0, handler.Requests);

        // Once the cache duration has passed since the file was written, the registry is asked and its answer replaces the file
        time.Advance(TimeSpan.FromMinutes(options.IdpMetadataCacheDurationInMinutes));
        Assert.Equal(["c"], await Names(options, handler));
        Assert.Equal(1, handler.Requests);
        Assert.Equal(["c"], await Names(Options(NewCache(), file: file), new FakeRegistryHandler { Status = HttpStatusCode.BadGateway }));
    }

    [Fact]
    public async Task Old_offline_file_is_used_at_the_first_request_and_refreshed_at_the_next_one()
    {
        var file = await WriteOfflineFile(Registry("a"), TimeSpan.FromDays(30));
        var handler = new FakeRegistryHandler { Json = Registry("b") };
        var options = Options(NewCache(), file: file);

        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(0, handler.Requests);

        Assert.Equal(["b"], await Names(options, handler));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task Offline_file_is_kept_when_the_registry_is_down_after_a_restart()
    {
        var file = await WriteOfflineFile(Registry("a", "b"), TimeSpan.FromDays(30));
        var down = new FakeRegistryHandler { Status = HttpStatusCode.BadGateway };
        var options = Options(NewCache(), file: file);

        Assert.Equal(["a", "b"], await Names(options, down));
        Assert.Equal(["a", "b"], await Names(options, down));
        Assert.Equal(1, down.Requests);

        // The registry is not asked again before the retry delay
        Assert.Equal(["a", "b"], await Names(options, down));
        Assert.Equal(1, down.Requests);

        down.Status = HttpStatusCode.OK;
        down.Json = Registry("c");
        time.Advance(IdPRegistryCache.RetryDelay + TimeSpan.FromSeconds(1));
        Assert.Equal(["c"], await Names(options, down));
    }

    [Fact]
    public async Task Offline_file_is_ignored_for_the_registries_that_are_already_in_memory()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        var file = Path.Combine(directory, "idps.json");
        var options = Options(cache, file: file);
        options.IdpMetadataCacheDurationInMinutes = 1;
        await Names(options, handler);

        // The file is changed behind the application: the list downloaded before is the one that keeps being used
        await File.WriteAllTextAsync(file, Registry("from-file"));
        time.Advance(TimeSpan.FromMinutes(5));
        handler.Status = HttpStatusCode.BadGateway;

        Assert.Equal(["a"], await Names(options, handler));
    }

    [Fact]
    public async Task Expired_list_is_served_without_waiting_when_the_background_refresh_is_active()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        cache.BackgroundRefreshActive = true;
        var options = Options(cache);
        Assert.Equal(["a"], await Names(options, handler));

        time.Advance(TimeSpan.FromDays(3));
        handler.Json = Registry("b");

        Assert.Equal(["a"], await Names(options, handler));
        Assert.Equal(1, handler.Requests);

        await cache.RefreshDueAsync(default);
        Assert.Equal(["b"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Expired_list_is_refreshed_by_the_request_when_the_background_refresh_is_not_active()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var options = Options(NewCache());
        await Names(options, handler);

        time.Advance(TimeSpan.FromDays(3));
        handler.Json = Registry("b");

        Assert.Equal(["b"], await Names(options, handler));
    }

    [Fact]
    public async Task List_is_refreshed_in_the_background_before_it_expires()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        cache.BackgroundRefreshActive = true;
        var options = Options(cache);
        await Names(options, handler);

        await cache.RefreshDueAsync(default);
        Assert.Equal(1, handler.Requests);

        handler.Json = Registry("b");
        time.Advance(TimeSpan.FromMinutes(options.IdpMetadataCacheDurationInMinutes * 0.95));
        await cache.RefreshDueAsync(default);

        Assert.Equal(2, handler.Requests);
        Assert.Equal(["b"], await Names(options, handler));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Failed_background_refresh_keeps_the_list_and_is_retried_after_the_retry_delay()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var cache = NewCache();
        cache.BackgroundRefreshActive = true;
        var options = Options(cache);
        await Names(options, handler);

        handler.Status = HttpStatusCode.BadGateway;
        time.Advance(TimeSpan.FromMinutes(options.IdpMetadataCacheDurationInMinutes));
        await cache.RefreshDueAsync(default);
        Assert.Equal(2, handler.Requests);
        Assert.Equal(["a"], await Names(options, handler));

        await cache.RefreshDueAsync(default);
        Assert.Equal(2, handler.Requests);

        handler.Status = HttpStatusCode.OK;
        handler.Json = Registry("b");
        time.Advance(IdPRegistryCache.RetryDelay + TimeSpan.FromSeconds(1));
        await cache.RefreshDueAsync(default);
        Assert.Equal(["b"], await Names(options, handler));
    }

    [Fact]
    public async Task Registered_registry_is_downloaded_at_startup_and_replaces_a_different_offline_file()
    {
        var file = await WriteOfflineFile(Registry("old"), TimeSpan.FromMinutes(5));
        var handler = new FakeRegistryHandler { Json = Registry("a", "b") };
        var cache = NewCache();
        cache.BackgroundRefreshActive = true;
        var options = Options(cache, file: file);

        cache.Register(options.CreateRegistrySource(new Factory(handler)));
        await cache.RefreshDueAsync(default);

        // The registry is asked even though the file is recent, and its answer wins
        Assert.Equal(1, handler.Requests);
        Assert.Equal(["a", "b"], await Names(options, handler));
        Assert.Equal(1, handler.Requests);
        Assert.Equal(["a", "b"], await Names(Options(NewCache(), file: file), new FakeRegistryHandler { Status = HttpStatusCode.BadGateway }));
    }

    [Fact]
    public async Task Hosted_service_downloads_the_registry_without_any_request()
    {
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddAuthentication().AddSpid(o =>
        {
            o.IdPRegistryURL = RegistryUrl;
            o.SignInScheme = "cookie";
        });
        services.AddHttpClient(nameof(SpidOptions)).ConfigurePrimaryHttpMessageHandler(() => handler);
        await using var provider = services.BuildServiceProvider();
        var service = provider.GetServices<Microsoft.Extensions.Hosting.IHostedService>().Single(h => h is IdPRegistryRefreshService);

        await service.StartAsync(default);
        try
        {
            for (var i = 0; i < 100 && handler.Requests == 0; i++)
            {
                await Task.Delay(100);
            }
            Assert.Equal(1, handler.Requests);
            Assert.True(provider.GetRequiredService<IdPRegistryCache>().BackgroundRefreshActive);
        }
        finally
        {
            await service.StopAsync(default);
        }
        Assert.False(provider.GetRequiredService<IdPRegistryCache>().BackgroundRefreshActive);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("corrupt")]
    [InlineData("empty")]
    public async Task Unusable_offline_file_does_not_hide_the_download_error(string kind)
    {
        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "idps.json");
        if (kind != "missing")
        {
            await File.WriteAllTextAsync(file, kind == "corrupt" ? "{ not json" : "[]");
        }
        var down = new FakeRegistryHandler { Status = HttpStatusCode.BadGateway };

        await Assert.ThrowsAsync<HttpRequestException>(() => Names(Options(NewCache(), file: file), down));
    }

    [Fact]
    public async Task Unwritable_offline_file_does_not_break_the_download()
    {
        Directory.CreateDirectory(directory);
        // A directory with the name of the file: the file cannot be created
        var file = Path.Combine(directory, "idps.json");
        Directory.CreateDirectory(file);
        var handler = new FakeRegistryHandler { Json = Registry("a") };

        Assert.Equal(["a"], await Names(Options(NewCache(), file: file), handler));
    }

    [Fact]
    public async Task Disabled_cache_does_not_use_the_cache_or_the_file()
    {
        var file = Path.Combine(directory, "idps.json");
        var handler = new FakeRegistryHandler { Json = Registry("a") };
        var options = Options(NewCache(), file: file);
        options.CacheIdpMetadata = false;

        await Names(options, handler);
        await Names(options, handler);

        Assert.Equal(2, handler.Requests);
        Assert.False(File.Exists(file));
    }
}
