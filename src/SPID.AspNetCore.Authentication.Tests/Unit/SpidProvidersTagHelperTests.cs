using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

public class SpidProvidersTagHelperTests
{
    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, false);
    }

    private sealed class Snapshot(SpidOptions options) : IOptionsSnapshot<SpidOptions>
    {
        public SpidOptions Value => options;

        public SpidOptions Get(string name) => options;
    }

    private static async Task<string> Render(string registry)
    {
        var options = new SpidOptions { IdPRegistryURL = "https://registry.test/idps", CacheIdpMetadata = false };
        var factory = new Factory(new FakeRegistryHandler { Json = registry });
        var helper = new SpidProvidersTagHelper(new Snapshot(options), null, factory, NullLogger<SpidProvidersTagHelper>.Instance)
        {
            ChallengeUrl = "/login"
        };
        var output = new TagHelperOutput("spid-providers", [], (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));

        await helper.ProcessAsync(new TagHelperContext([], new Dictionary<object, object>(), "test"), output);

        return output.Content.GetContent();
    }

    [Fact]
    public async Task Each_provider_is_announced_with_its_name_and_not_with_its_code()
    {
        // The code of a provider in the registry is its VAT number
        var html = await Render("""
            [{"entity_id":"https://idp.test/","code":"01234567890","organization_name":"IdP","organization_display_name":"IdP di prova",
              "logo_uri":"https://idp.test/logo.svg","signing_certificate_x509":[],"single_sign_on_service":[],"single_logout_service":[]}]
            """);

        Assert.Contains("<a href=\"/login?idpname=01234567890\"><span class=\"spid-sr-only\">IdP di prova</span>", html);
        Assert.Contains("<img alt=\"IdP di prova\" src=\"https://idp.test/logo.svg\"", html);
    }
}
