using System.Net;
using Microsoft.Extensions.DependencyInjection;
using ServiceProvider = SPID.AspNetCore.Authentication.Models.ServiceProviders.ServiceProvider;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Models.ServiceProviders;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Handler;

/// <summary>The endpoints that publish the metadata of the service providers.</summary>
public class MetadataEndpointTests
{
    private sealed class Factory : IServiceProvidersFactory
    {
        public static int Calls;

        public Task<List<ServiceProvider>> GetServiceProviders()
        {
            Interlocked.Increment(ref Calls);
            var provider = MetadataFixtures.Private();
            provider.FileName = "from-factory.xml";
            return Task.FromResult(new List<ServiceProvider> { provider });
        }
    }

    private static Task<SpidTestHost> Start(bool withFactory = false) => SpidTestHost.StartAsync(
        configure: o =>
        {
            var provider = MetadataFixtures.Public();
            provider.FileName = "sp.xml";
            o.ServiceProviders.Add(provider);
        },
        services: s =>
        {
            if (withFactory) s.AddScoped<IServiceProvidersFactory, Factory>();
        },
        beforeSpid: app => app.AddSpidSPMetadataEndpoints());

    [Fact]
    public async Task Configured_service_provider_is_published_as_signed_xml()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/metadata-spid/sp.xml");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("application/xml", response.Content.Headers.ContentType.ToString());
        var checker = new SpidMetadataChecker(await response.Content.ReadAsStringAsync());
        checker.ProfileSpidSpPublic(MetadataFixtures.XsdDirectory);
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
    }

    [Fact]
    public async Task Path_is_case_insensitive()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/METADATA-SPID/SP.XML");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Unknown_metadata_is_not_found()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/metadata-spid/other.xml");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Service_providers_of_the_factory_are_published()
    {
        await using var host = await Start(withFactory: true);

        var response = await host.GetAsync("/metadata-spid/from-factory.xml");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var checker = new SpidMetadataChecker(await response.Content.ReadAsStringAsync());
        checker.ProfileSpidSpPrivate(MetadataFixtures.XsdDirectory);
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
    }

    [Fact]
    public async Task Factory_is_not_called_for_the_other_requests()
    {
        await using var host = await Start(withFactory: true);
        var before = Factory.Calls;

        await host.GetAsync("/me");
        await host.GetAsync("/bye");

        Assert.Equal(before, Factory.Calls);
    }

    [Fact]
    public async Task Factory_providers_do_not_accumulate_in_the_options()
    {
        await using var host = await Start(withFactory: true);

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/metadata-spid/from-factory.xml")).StatusCode);
        }

        // the list of the options holds only the provider configured at startup
        var options = host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<SpidOptions>>().Get(SpidDefaults.AuthenticationScheme);
        Assert.Single(options.ServiceProviders);
    }
}
