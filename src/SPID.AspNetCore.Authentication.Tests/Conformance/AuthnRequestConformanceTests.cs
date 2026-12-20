using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Conformance;

/// <summary>
/// The AuthnRequest tests of the SPID validation (spid-sp-test, "--authn-url"): the request that the service provider
/// sends to the identity provider, in both bindings, has to be compliant with the technical rules.
/// </summary>
public class AuthnRequestConformanceTests(ITestOutputHelper output)
{
    private static string Metadata() => MetadataFixtures.Public().Serialize().result;

    private static async Task<SpidTestHost.SentMessage> RequestAsync(SpidTestHost host)
    {
        var response = await host.GetAsync("/login?idpName=TestIdp");
        return await SpidTestHost.ReadSentMessageAsync(response);
    }

    [Theory]
    [InlineData(RequestMethod.Post, 1)]
    [InlineData(RequestMethod.Post, 2)]
    [InlineData(RequestMethod.Post, 3)]
    [InlineData(RequestMethod.Redirect, 1)]
    [InlineData(RequestMethod.Redirect, 2)]
    [InlineData(RequestMethod.Redirect, 3)]
    public async Task Request_passes_the_profile_checks(RequestMethod method, int level)
    {
        await using var host = await SpidTestHost.StartAsync(method, o => o.SecurityLevel = level);

        var message = await RequestAsync(host);
        Assert.Equal(method == RequestMethod.Post, message.IsPost);
        Assert.Equal(method == RequestMethod.Post ? "https://idp.test/sso" : "https://idp.test/sso-redirect", message.Url);

        var checker = new SpidAuthnRequestChecker(message.Xml, Metadata());
        checker.ProfileSpidSp(MetadataFixtures.XsdDirectory, message.RelayState);
        if (message.IsPost)
        {
            checker.TestSignature();
            checker.TestXmlDsig();
        }
        else
        {
            checker.TestRedirectSignatureAlgorithm(message.SigAlg);
            checker.TestXmlDsig(message.RawQuery, message.SigAlg, message.Signature);
        }

        output.WriteLine(checker.Report.ToString());
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
        Assert.Contains($"SpidL{level}", message.Xml);
    }

    [Fact]
    public async Task Request_uses_the_assertion_consumer_service_index_when_the_url_is_not_configured()
    {
        await using var host = await SpidTestHost.StartAsync(RequestMethod.Post, o =>
        {
            o.AssertionConsumerServiceURL = null;
            o.AssertionConsumerServiceIndex = 0;
        });

        var message = await RequestAsync(host);

        var checker = new SpidAuthnRequestChecker(message.Xml, Metadata());
        checker.ProfileSpidSp(MetadataFixtures.XsdDirectory, message.RelayState);
        checker.TestSignature();
        checker.TestXmlDsig();
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
        Assert.Contains("AssertionConsumerServiceIndex=\"0\"", message.Xml);
        Assert.DoesNotContain("AssertionConsumerServiceURL", message.Xml);
    }

    [Fact]
    public async Task Request_sent_with_the_post_binding_is_signed_with_a_strong_algorithm()
    {
        await using var host = await SpidTestHost.StartAsync();

        var message = await RequestAsync(host);

        Assert.Contains("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", message.Xml);
        Assert.Contains("http://www.w3.org/2001/04/xmlenc#sha256", message.Xml);
        Assert.DoesNotContain("rsa-sha1", message.Xml);
    }

    [Fact]
    public async Task Relay_state_is_not_intelligible_and_correlates_with_the_request()
    {
        await using var host = await SpidTestHost.StartAsync();

        var message = await RequestAsync(host);

        Assert.DoesNotContain("http", message.RelayState);
        Assert.Contains(message.RelayState, message.Xml); // the RelayState is the identifier of the request
    }

    [Fact]
    public async Task Tampered_request_does_not_pass_the_signature_check()
    {
        await using var host = await SpidTestHost.StartAsync();

        var message = await RequestAsync(host);
        var tampered = message.Xml.Replace("SpidL2", "SpidL1");

        var checker = new SpidAuthnRequestChecker(tampered, Metadata());
        checker.TestXmlDsig();

        Assert.False(checker.Report.IsCompliant);
    }

    [Fact]
    public async Task Request_signed_by_another_key_does_not_pass_the_signature_check()
    {
        await using var host = await SpidTestHost.StartAsync(configure: o => o.Certificate = TestPki.Attacker);

        var message = await RequestAsync(host);

        var checker = new SpidAuthnRequestChecker(message.Xml, Metadata());
        checker.TestXmlDsig();

        Assert.False(checker.Report.IsCompliant);
    }

    [Fact]
    public async Task Request_for_an_unknown_issuer_does_not_match_the_metadata()
    {
        await using var host = await SpidTestHost.StartAsync(configure: o => o.EntityId = "https://another.sp.test/");

        var message = await RequestAsync(host);

        var checker = new SpidAuthnRequestChecker(message.Xml, Metadata());
        checker.TestIssuer();

        Assert.False(checker.Report.IsCompliant);
    }

    [Fact]
    public async Task Request_with_an_unknown_attribute_consuming_service_index_does_not_match_the_metadata()
    {
        await using var host = await SpidTestHost.StartAsync(configure: o => o.AttributeConsumingServiceIndex = 9);

        var message = await RequestAsync(host);

        var checker = new SpidAuthnRequestChecker(message.Xml, Metadata());
        checker.TestAuthnRequestSpid();

        Assert.False(checker.Report.IsCompliant);
    }
}
