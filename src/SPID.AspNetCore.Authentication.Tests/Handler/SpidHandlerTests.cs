using Microsoft.AspNetCore.WebUtilities;
using System.Net;
using System.Text.Json;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Handler;

/// <summary>The authentication handler in a hosted application: challenge, callback and sign out.</summary>
public class SpidHandlerTests
{
    private static async Task<Dictionary<string, string>> LoginAsync(SpidTestHost host, Action<ResponseValues> configure = null)
    {
        var challenge = await host.GetAsync("/login?idpName=TestIdp");
        var request = await SpidTestHost.ReadSentMessageAsync(challenge);

        var response = await SpidFlow.PostResponseAsync(host, "/signin-spid", request.RelayState, SpidFlow.SignedResponse(host, request.Xml, configure));
        Assert.True(SpidFlow.IsRedirect(response), $"Unexpected status {response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        Assert.Equal("/me", response.Headers.Location.OriginalString);

        var me = await host.GetAsync("/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        return JsonSerializer.Deserialize<Dictionary<string, string>>(await me.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(RequestMethod.Post)]
    [InlineData(RequestMethod.Redirect)]
    public async Task Login_creates_the_principal_from_the_response(RequestMethod method)
    {
        await using var host = await SpidTestHost.StartAsync(method);

        var claims = await LoginAsync(host);

        Assert.Equal("SpidValidator", claims["Name"]);
        Assert.Equal("AgID", claims["FamilyName"]);
        Assert.Equal("GDASDV00A01H501J", claims["FiscalNumber"]);
        Assert.Equal("TINIT-GDASDV00A01H501J", claims["RawFiscalNumber"]);
        Assert.Equal("spid.tech@agid.gov.it", claims["Email"]);
        Assert.Equal("2000-01-01", claims["DateOfBirth"]);
        Assert.Equal("AGID-001", claims["SpidCode"]);
    }

    [Fact]
    public async Task Login_uses_the_configured_principal_name_claim()
    {
        await using var host = await SpidTestHost.StartAsync(configure: o => o.PrincipalNameClaimType = SpidClaimTypes.FiscalNumber);

        var claims = await LoginAsync(host);

        Assert.Equal("GDASDV00A01H501J", claims[System.Security.Claims.ClaimTypes.NameIdentifier]);
    }

    [Fact]
    public async Task Challenge_for_an_identity_provider_of_the_registry_works()
    {
        await using var host = await SpidTestHost.StartAsync(addIdentityProviderToOptions: false);
        host.Registry.Json = $$"""
            [{
              "entity_id": "{{SpidTestContext.IdpEntityId}}", "code": "TestIdp",
              "organization_name": "Test", "organization_display_name": "Test", "logo_uri": "https://idp.test/logo.png",
              "signing_certificate_x509": ["{{TestPki.Base64(host.Context.IdpCertificate)}}"],
              "single_sign_on_service": [
                { "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", "Location": "https://idp.test/sso" },
                { "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "Location": "https://idp.test/sso-redirect" }],
              "single_logout_service": [
                { "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", "Location": "https://idp.test/slo" }]
            }]
            """;

        var claims = await LoginAsync(host);

        Assert.Equal("SpidValidator", claims["Name"]);
        Assert.True(host.Registry.Requests > 0);
    }

    [Fact]
    public async Task Response_with_invalid_signature_is_rejected()
    {
        await using var host = await SpidTestHost.StartAsync();
        var challenge = await host.GetAsync("/login?idpName=TestIdp");
        var request = await SpidTestHost.ReadSentMessageAsync(challenge);
        var forged = SamlResponseBuilder.Sign(
            SamlResponseBuilder.Render(SamlResponseBuilder.DefaultBlocks(SpidFlow.ValuesFor(host, request.Xml))),
            TestPki.Attacker, TestPki.Attacker);

        var failure = await Record.ExceptionAsync(async () => await SpidFlow.PostResponseAsync(host, "/signin-spid", request.RelayState, forged));

        // the handler fails the authentication: the exception is the one of the remote authentication
        Assert.NotNull(failure);
        var me = await host.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
    }

    [Fact]
    public async Task State_cookie_is_not_readable_by_scripts()
    {
        await using var host = await SpidTestHost.StartAsync();

        var challenge = await host.GetAsync("/login?idpName=TestIdp");

        var cookie = Assert.Single(challenge.Headers.GetValues("Set-Cookie"), c => c.StartsWith("Spid.Properties=", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=none", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Response_without_the_state_cookie_is_rejected()
    {
        await using var host = await SpidTestHost.StartAsync();
        var challenge = await host.GetAsync("/login?idpName=TestIdp");
        var request = await SpidTestHost.ReadSentMessageAsync(challenge);
        var response = SpidFlow.SignedResponse(host, request.Xml);

        await using var other = await SpidTestHost.StartAsync();
        var failure = await Record.ExceptionAsync(async () => await SpidFlow.PostResponseAsync(other, "/signin-spid", request.RelayState, response));

        Assert.NotNull(failure);
    }

    [Fact]
    public async Task Response_for_another_request_is_rejected()
    {
        await using var host = await SpidTestHost.StartAsync();
        var challenge = await host.GetAsync("/login?idpName=TestIdp");
        var request = await SpidTestHost.ReadSentMessageAsync(challenge);

        var failure = await Record.ExceptionAsync(async () =>
            await SpidFlow.PostResponseAsync(host, "/signin-spid", request.RelayState, SpidFlow.SignedResponse(host, request.Xml, v => v.AuthnRequestId = "_another")));

        Assert.NotNull(failure);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Login_and_logout_with_the_post_binding()
    {
        await using var host = await SpidTestHost.StartAsync();
        await LoginAsync(host);

        var logout = await host.GetAsync("/logout");
        var request = await SpidTestHost.ReadSentMessageAsync(logout);
        Assert.True(request.IsPost);
        Assert.Equal("https://idp.test/slo", request.Url);
        Assert.Contains("LogoutRequest", request.Xml);

        var response = await SpidFlow.PostResponseAsync(host, "/signout-spid", request.RelayState, SpidFlow.SignedLogoutResponse(host, request.Xml));

        Assert.True(SpidFlow.IsRedirect(response), await response.Content.ReadAsStringAsync());
        Assert.Equal("/bye", response.Headers.Location.OriginalString);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_signed_by_another_key_does_not_sign_the_user_out()
    {
        await using var host = await SpidTestHost.StartAsync();
        await LoginAsync(host);
        var request = await SpidTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = await SpidFlow.PostResponseAsync(host, "/signout-spid", request.RelayState,
            SpidFlow.SignedLogoutResponse(host, request.Xml, signer: TestPki.Attacker)));

        // the forged response is rejected, either with an error or without redirecting
        Assert.True(failure is not null || !SpidFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_for_another_request_does_not_sign_the_user_out()
    {
        await using var host = await SpidTestHost.StartAsync();
        await LoginAsync(host);
        var request = await SpidTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        var response = await SpidFlow.PostResponseAsync(host, "/signout-spid", request.RelayState,
            SpidFlow.SignedLogoutResponse(host, request.Xml, inResponseTo: "_another"));

        Assert.False(SpidFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_with_a_failure_status_does_not_sign_the_user_out()
    {
        await using var host = await SpidTestHost.StartAsync();
        await LoginAsync(host);
        var request = await SpidTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        var response = await SpidFlow.PostResponseAsync(host, "/signout-spid", request.RelayState,
            SpidFlow.SignedLogoutResponse(host, request.Xml, status: "urn:oasis:names:tc:SAML:2.0:status:Responder"));

        Assert.False(SpidFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_with_the_redirect_binding_sends_a_signed_request()
    {
        await using var host = await SpidTestHost.StartAsync(RequestMethod.Redirect);
        await LoginAsync(host);

        var request = await SpidTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        Assert.False(request.IsPost);
        Assert.Equal("https://idp.test/slo-redirect", request.Url);
        Assert.NotNull(request.Signature);
        Assert.Equal("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", request.SigAlg);
    }

    [Fact]
    public async Task Callback_accepts_the_response_sent_with_the_redirect_binding()
    {
        await using var host = await SpidTestHost.StartAsync();
        var challenge = await host.GetAsync("/login?idpName=TestIdp");
        var request = await SpidTestHost.ReadSentMessageAsync(challenge);
        var signed = SpidFlow.SignedResponse(host, request.Xml);
        // an unsigned-by-query response: the signature is the one embedded in the message

        var response = await host.GetAsync($"/signin-spid?SAMLResponse={Uri.EscapeDataString(SpidFlow.Compress(signed))}&RelayState={Uri.EscapeDataString(request.RelayState)}");

        Assert.True(SpidFlow.IsRedirect(response), await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Callback_without_message_is_skipped_when_unrecognized_requests_are_allowed()
    {
        await using var host = await SpidTestHost.StartAsync(configure: o => o.SkipUnrecognizedRequests = true);

        var response = await host.GetAsync("/signin-spid");

        // the request is passed to the next middleware: there is no endpoint for the callback path
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Theory]
    [InlineData("GET", "")]
    [InlineData("GET", "SAMLResponse=PGEvPg==")]
    [InlineData("GET", "RelayState=state")]
    [InlineData("POST", "")]
    [InlineData("POST", "RelayState=state")]
    [InlineData("POST", "SAMLResponse=")]
    [InlineData("GET", "SAMLResponse=&RelayState=state")]
    public async Task Logout_callback_without_message_is_skipped(string method, string parameters)
    {
        await using var host = await SpidTestHost.StartAsync();
        await LoginAsync(host);

        var response = method == "GET"
            ? await host.GetAsync("/signout-spid?" + parameters)
            : await host.PostFormAsync("/signout-spid", QueryHelpers.ParseQuery(parameters).ToDictionary(p => p.Key, p => p.Value.ToString()));

        // the request is passed to the next middleware: there is no endpoint for the callback path
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Challenge_for_an_unknown_identity_provider_fails()
    {
        await using var host = await SpidTestHost.StartAsync();

        var failure = await Record.ExceptionAsync(async () => await host.GetAsync("/login?idpName=Unknown"));

        Assert.NotNull(failure);
    }
}
