using System.Security.Cryptography.Xml;
using System.Xml;
using SPID.AspNetCore.Authentication.Helpers;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

/// <summary>
/// The signatures of the responses are created by other tools (xmlsec1, for instance) with a formatting that differs
/// from the one of the .NET libraries: indented XML, and a KeyInfo whose certificate can be empty.
/// </summary>
public class SignatureFormatTests
{
    private const string Xml = @"<samlp:Response xmlns:samlp=""urn:oasis:names:tc:SAML:2.0:protocol"" xmlns:saml=""urn:oasis:names:tc:SAML:2.0:assertion"" xmlns:ds=""http://www.w3.org/2000/09/xmldsig#"" ID=""_response1"" Version=""2.0"">
    <saml:Issuer>https://idp.example.org</saml:Issuer>
    <samlp:Status><samlp:StatusCode Value=""urn:oasis:names:tc:SAML:2.0:status:Success""/></samlp:Status>
    <saml:Assertion ID=""_assertion1"" Version=""2.0"">
        <saml:Issuer>https://idp.example.org</saml:Issuer>
        <saml:Subject>
            <saml:NameID>
                    value
            </saml:NameID>
        </saml:Subject>
    </saml:Assertion>
</samlp:Response>";

    private static XmlDocument CreateSignedDocument(bool emptyCertificate)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(Xml);
        var root = document.DocumentElement!;
        var assertion = (XmlElement)root.GetElementsByTagName("Assertion", "urn:oasis:names:tc:SAML:2.0:assertion")[0]!;

        // like xmlsec1 does with a template: the certificate is empty when the signatures are computed
        XmlElement Sign(XmlElement element)
        {
            var signature = SamlResponseBuilder.CreateSignature(document, element, TestPki.Idp);
            if (emptyCertificate)
            {
                foreach (XmlElement certificate in signature.GetElementsByTagName("X509Certificate", SignedXml.XmlDsigNamespaceUrl))
                {
                    certificate.InnerText = string.Empty;
                }
            }
            return (XmlElement)document.ImportNode(signature, true);
        }

        assertion.InsertAfter(Sign(assertion), assertion.FirstChild);
        root.InsertAfter(Sign(root), root.GetElementsByTagName("Issuer", "urn:oasis:names:tc:SAML:2.0:assertion")[0]);

        return document;
    }

    private static IdentityProvider Idp() => new() { EntityId = "https://idp.example.org", X509SigningCertificates = [TestPki.Base64(TestPki.Idp)] };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Indented_message_with_valid_signatures_is_accepted(bool emptyCertificate)
    {
        var document = CreateSignedDocument(emptyCertificate);

        Assert.True(XmlHelpers.VerifySignature(document, Idp()));
    }

    [Fact]
    public void Tampered_indented_message_is_rejected_even_with_an_empty_certificate()
    {
        var document = CreateSignedDocument(emptyCertificate: true);
        document.GetElementsByTagName("NameID", "urn:oasis:names:tc:SAML:2.0:assertion")[0]!.InnerText = "another";

        Assert.False(XmlHelpers.VerifySignature(document, Idp()));
    }
}
