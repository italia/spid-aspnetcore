using SPID.AspNetCore.Authentication.Helpers;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

public class RedirectSignatureTests
{
    private static readonly string signed = SpidFlow.SignedLogoutQuery(host: null, "state", "<message/>", signer: TestPki.Idp);

    [Fact]
    public void Signed_query_is_accepted() =>
        Assert.True(RedirectSignatureHelpers.VerifyResponse("?" + signed, [TestPki.Idp]));

    [Fact]
    public void Any_certificate_of_the_identity_provider_can_verify_the_query() =>
        Assert.True(RedirectSignatureHelpers.VerifyResponse("?" + signed, [TestPki.Attacker, TestPki.Idp]));

    [Fact]
    public void Query_is_rejected_without_certificates() =>
        Assert.False(RedirectSignatureHelpers.VerifyResponse("?" + signed, []));

    // Request.Query decodes the names of the parameters: the message used could be the one that is not signed
    [Theory]
    [InlineData("SAMLResponse")]
    [InlineData("samlresponse")]
    [InlineData("%53AMLResponse")]
    public void Query_with_two_messages_is_rejected(string name)
    {
        Assert.False(RedirectSignatureHelpers.VerifyResponse($"?{name}=forged&{signed}", [TestPki.Idp]));
        Assert.False(RedirectSignatureHelpers.VerifyResponse($"?{signed}&{name}=forged", [TestPki.Idp]));
    }
}
