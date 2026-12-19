using System.Security.Cryptography.X509Certificates;
using SPID.AspNetCore.Authentication.Exceptions;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Saml;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// The actors of a SPID authentication: the service provider under test, a test identity provider and the AuthnRequest.
/// </summary>
internal sealed class SpidTestContext
{
    public const string SpEntityId = "https://sp.test/";
    public const string IdpEntityId = "https://idp.test/";
    public const string AssertionConsumerUrl = "https://sp.test/signin-spid";

    public X509Certificate2 SpCertificate { get; } = TestPki.Sp;
    public X509Certificate2 IdpCertificate { get; } = TestPki.Idp;

    public IdentityProvider IdentityProvider { get; }
    public AuthnRequestType Request { get; }
    public DateTimeOffset Now { get; } = DateTimeOffset.UtcNow;

    public SpidTestContext(int securityLevel = 2, string assertionConsumerServiceUrl = AssertionConsumerUrl, ushort? assertionConsumerServiceIndex = null)
    {
        IdentityProvider = new IdentityProvider
        {
            Name = "TestIdp",
            EntityId = IdpEntityId,
            ProviderType = ProviderType.IdentityProvider,
            X509SigningCertificates = [TestPki.Base64(IdpCertificate)],
            SingleSignOnServiceUrlPost = "https://idp.test/sso",
            SingleSignOnServiceUrlRedirect = "https://idp.test/sso-redirect",
            SingleSignOutServiceUrlPost = "https://idp.test/slo",
            SingleSignOutServiceUrlRedirect = "https://idp.test/slo-redirect",
        };

        Request = SamlHandler.GetAuthnRequest(
            Guid.NewGuid().ToString(),
            SpEntityId,
            assertionConsumerServiceUrl,
            assertionConsumerServiceIndex,
            1,
            SpCertificate,
            securityLevel,
            RequestMethod.Post,
            IdentityProvider);

        // the request has been issued a little while ago
        Request.IssueInstant = (Now - TimeSpan.FromSeconds(30)).UtcDateTime.ToString(SamlDefaultSettings.DateTimeFormat);
    }

    public ResponseValues NewValues() => new()
    {
        AuthnRequestId = Request.ID,
        Issuer = IdpEntityId,
        NameIdNameQualifier = IdpEntityId,
        Audience = SpEntityId,
        AssertionConsumerUrl = Request.AssertionConsumerServiceURL ?? AssertionConsumerUrl,
        IssueInstant = SamlResponseBuilder.Utc(Now),
        AuthnInstant = SamlResponseBuilder.Utc(Now),
        NotOnOrAfter = SamlResponseBuilder.Utc(Now.AddMinutes(5)),
    };

    /// <summary>
    /// Runs the validation of the response like the authentication handler does (deserialization and validation).
    /// Returns null when the response is accepted, otherwise the exception that rejected it.
    /// </summary>
    public SpidException Validate(string serializedResponse, TimeSpan? clockSkew = null, SignatureValidationOptions options = null)
    {
        try
        {
            var response = SamlHandler.GetAuthnResponse(serializedResponse);
            response.ValidateAuthnResponse(Request, IdentityProvider, serializedResponse, clockSkew ?? TimeSpan.FromSeconds(10), options);
            return null;
        }
        catch (SpidException exception)
        {
            return exception;
        }
    }
}
