using System.Security.Claims;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

public class SpidOptionsTests
{
    private sealed class Factory(FakeRegistryHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, false);
    }

    private static string Registry(params (string code, string entity)[] providers)
        => "[" + string.Join(",", providers.Select(p => $$"""
            {"entity_id":"{{p.entity}}","code":"{{p.code}}","organization_name":"{{p.code}}","organization_display_name":"{{p.code}}",
             "signing_certificate_x509":["AAAA"],
             "single_sign_on_service":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST","Location":"https://{{p.code}}/sso"}],
             "single_logout_service":[{"Binding":"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect","Location":"https://{{p.code}}/slo"}]}
            """)) + "]";

    private static IdentityProvider Provider(string name, ProviderType type) => new() { Name = name, EntityId = "https://" + name, ProviderType = type };

    [Fact]
    public async Task Registry_is_read_once_while_the_cache_is_valid()
    {
        var handler = new FakeRegistryHandler { Json = Registry(("a", "https://a/"), ("b", "https://b/")) };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", CacheIdpMetadata = true };

        var first = (await options.GetIdentityProviders(new Factory(handler))).ToList();
        var second = (await options.GetIdentityProviders(new Factory(handler))).ToList();

        Assert.Equal(2, first.Count);
        Assert.Equal(2, second.Count);
        Assert.Equal(1, handler.Requests);
        Assert.Equal("https://a/sso", first[0].SingleSignOnServiceUrlPost);
        Assert.Equal("https://a/slo", first[0].SingleSignOutServiceUrlRedirect);
        Assert.Equal(["AAAA"], first[0].X509SigningCertificates);
    }

    [Fact]
    public async Task Registry_is_read_every_time_when_the_cache_is_disabled()
    {
        var handler = new FakeRegistryHandler { Json = Registry(("a", "https://a/")) };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", CacheIdpMetadata = false };

        await options.GetIdentityProviders(new Factory(handler));
        await options.GetIdentityProviders(new Factory(handler));

        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Registry_is_read_again_when_the_cache_expires()
    {
        var handler = new FakeRegistryHandler { Json = Registry(("a", "https://a/")) };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", IdpMetadataCacheDurationInMinutes = -1 };

        await options.GetIdentityProviders(new Factory(handler));
        await options.GetIdentityProviders(new Factory(handler));

        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task Empty_registry_gives_only_the_configured_providers()
    {
        var handler = new FakeRegistryHandler { Json = " " };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/" };
        options.AddIdentityProviders([Provider("configured", ProviderType.IdentityProvider)]);

        var providers = (await options.GetIdentityProviders(new Factory(handler))).ToList();

        Assert.Equal(["configured"], providers.Select(p => p.Name));
    }

    [Fact]
    public async Task Providers_of_the_registry_are_not_added_to_the_configured_ones()
    {
        var handler = new FakeRegistryHandler { Json = Registry(("a", "https://a/")) };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", CacheIdpMetadata = false };
        options.AddIdentityProviders([Provider("configured", ProviderType.IdentityProvider)]);

        var first = (await options.GetIdentityProviders(new Factory(handler))).ToList();
        var second = (await options.GetIdentityProviders(new Factory(handler))).ToList();

        Assert.Equal(2, first.Count);
        Assert.Equal(2, second.Count);
    }

    [Theory]
    [InlineData(false, false, 1)]
    [InlineData(true, false, 2)]
    [InlineData(false, true, 2)]
    [InlineData(true, true, 3)]
    public async Task Validators_are_listed_only_when_enabled(bool local, bool staging, int expected)
    {
        var handler = new FakeRegistryHandler { Json = "[]" };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", IsLocalValidatorEnabled = local, IsStagingValidatorEnabled = staging };
        options.AddIdentityProviders(
        [
            Provider("idp", ProviderType.IdentityProvider),
            Provider("local", ProviderType.DevelopmentProvider),
            Provider("staging", ProviderType.StagingProvider),
        ]);

        var providers = await options.GetIdentityProviders(new Factory(handler));

        Assert.Equal(expected, providers.Count());
    }

    [Fact]
    public async Task Order_of_the_registry_providers_can_be_randomized()
    {
        var handler = new FakeRegistryHandler { Json = Registry(Enumerable.Range(0, 30).Select(i => ($"idp{i}", $"https://idp{i}/")).ToArray()) };
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/", RandomIdentityProvidersOrder = true };

        var providers = (await options.GetIdentityProviders(new Factory(handler))).Select(p => p.Name).ToList();

        Assert.Equal(30, providers.Count);
        Assert.Equal(30, providers.Distinct().Count());
    }

    [Fact]
    public void Principal_helpers_find_the_claims_by_spid_type()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(SpidClaimTypes.FiscalNumber.Value, "ABC")], "test"));

        Assert.Equal("ABC", principal.FindFirstValue(SpidClaimTypes.FiscalNumber));
        Assert.Equal("ABC", principal.FindFirst(SpidClaimTypes.FiscalNumber).Value);
        Assert.Null(principal.FindFirst(SpidClaimTypes.Name));
    }

    [Fact]
    public void Claim_types_are_unique_and_map_to_saml_attributes()
    {
        Assert.Equal("FiscalNumber", SpidClaimTypes.FiscalNumber.Value);
        Assert.Equal("fiscalNumber", SpidClaimTypes.FiscalNumber.GetSamlAttributeName());
        Assert.Equal("spidCode", SpidClaimTypes.SpidCode.GetSamlAttributeName());
    }
}
