using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// Values used to fill the response template. Mirrors the variables of the spid-sp-test response templates.
/// </summary>
internal sealed class ResponseValues
{
    public string AssertionConsumerUrl { get; set; } = "https://sp.test/signin-spid";
    public string AuthnRequestId { get; set; }
    public string Issuer { get; set; }
    public string Audience { get; set; }
    public string IssueInstant { get; set; }
    public string NotOnOrAfter { get; set; }
    public string AuthnInstant { get; set; }
    public string ResponseId { get; set; } = "_" + Guid.NewGuid();
    public string AssertionId { get; set; } = "_" + Guid.NewGuid();
    public string NameId { get; set; } = "_" + Guid.NewGuid();
    public string SessionIndex { get; set; } = "_" + Guid.NewGuid();
    public string NameIdNameQualifier { get; set; }
    public string AuthnContextClassRef { get; set; } = "https://www.spid.gov.it/SpidL2";
    public bool AttributesNameFormat { get; set; } = true;

    public Dictionary<string, string> Attributes { get; set; } = new()
    {
        ["spidCode"] = "AGID-001",
        ["name"] = "SpidValidator",
        ["familyName"] = "AgID",
        ["fiscalNumber"] = "TINIT-GDASDV00A01H501J",
        ["email"] = "spid.tech@agid.gov.it",
        ["dateOfBirth"] = "2000-01-01",
    };
}

/// <summary>
/// Port of the Jinja response templates used by spid-sp-test: a base Response with named blocks that every
/// test case can override.
/// </summary>
internal static class SamlResponseBuilder
{
    public const string SignatureResponseMarker = "<!--SIGNATURE-RESPONSE-->";
    public const string SignatureAssertionMarker = "<!--SIGNATURE-ASSERTION-->";

    public const string Samlp = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string Saml = "urn:oasis:names:tc:SAML:2.0:assertion";
    public const string Ds = "http://www.w3.org/2000/09/xmldsig#";

    public const string EntityFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

    public static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    /// <summary>The default value of every overridable block, with the template placeholders already filled.</summary>
    public static Dictionary<string, string> DefaultBlocks(ResponseValues v)
    {
        var nameFormat = v.AttributesNameFormat ? " NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\"" : string.Empty;
        var attributes = string.Concat(v.Attributes.Select(a =>
            $"<saml:Attribute Name=\"{a.Key}\"{nameFormat}><saml:AttributeValue xsi:type=\"xs:string\">{a.Value}</saml:AttributeValue></saml:Attribute>"));

        return new Dictionary<string, string>
        {
            ["pre"] = "",
            ["Destination"] = $"Destination=\"{v.AssertionConsumerUrl}\"",
            ["ResponseID"] = $"ID=\"{v.ResponseId}\"",
            ["InResponseTo"] = $"InResponseTo=\"{v.AuthnRequestId}\"",
            ["IssueInstant"] = $"IssueInstant=\"{v.IssueInstant}\"",
            ["Version"] = "Version=\"2.0\"",
            ["Issuer"] = $"<saml:Issuer Format=\"{EntityFormat}\">{v.Issuer}</saml:Issuer>",
            ["response_signature"] = SignatureResponseMarker,
            ["Status"] = "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            ["Assertion"] = "{AssertionTag}{AssertionIssuer}{assertion_signature}{SubjectTag}{Conditions}{AuthnStatement}{AttributeStatement}</saml:Assertion>",
            ["AssertionTag"] = $"<saml:Assertion ID=\"{v.AssertionId}\" IssueInstant=\"{v.IssueInstant}\" Version=\"2.0\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">",
            ["AssertionIssuer"] = $"<saml:Issuer Format=\"{EntityFormat}\">{v.Issuer}</saml:Issuer>",
            ["assertion_signature"] = SignatureAssertionMarker,
            ["SubjectTag"] = "<saml:Subject>{SubjectNameID}{SubjectConfirmation}</saml:Subject>",
            ["SubjectNameID"] = $"<saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:transient\" NameQualifier=\"{v.NameIdNameQualifier}\">{v.NameId}</saml:NameID>",
            ["SubjectConfirmation"] = $"<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{v.AuthnRequestId}\" NotOnOrAfter=\"{v.NotOnOrAfter}\" Recipient=\"{v.AssertionConsumerUrl}\" /></saml:SubjectConfirmation>",
            ["Conditions"] = $"<saml:Conditions NotBefore=\"{v.IssueInstant}\" NotOnOrAfter=\"{v.NotOnOrAfter}\">{{AudienceRestriction}}</saml:Conditions>",
            ["AudienceRestriction"] = $"<saml:AudienceRestriction><saml:Audience>{v.Audience}</saml:Audience></saml:AudienceRestriction>",
            ["AuthnStatement"] = $"<saml:AuthnStatement AuthnInstant=\"{v.AuthnInstant}\" SessionIndex=\"{v.SessionIndex}\">{{AuthnContext}}</saml:AuthnStatement>",
            ["AuthnContext"] = $"<saml:AuthnContext><saml:AuthnContextClassRef>{v.AuthnContextClassRef}</saml:AuthnContextClassRef></saml:AuthnContext>",
            ["AttributeStatement"] = $"<saml:AttributeStatement>{attributes}</saml:AttributeStatement>",
        };
    }

    /// <summary>Renders the template applying the overridden blocks.</summary>
    public static string Render(Dictionary<string, string> blocks)
    {
        string Expand(string name)
        {
            var text = blocks[name];
            foreach (var key in blocks.Keys.Where(k => k != name && text.Contains("{" + k + "}")).ToList())
            {
                text = text.Replace("{" + key + "}", Expand(key));
            }
            return text;
        }

        var response = $"<samlp:Response {Expand("Destination")} {Expand("ResponseID")} {Expand("InResponseTo")} {Expand("IssueInstant")} {Expand("Version")} xmlns:ds=\"{Ds}\" xmlns:saml=\"{Saml}\" xmlns:samlp=\"{Samlp}\">"
            + Expand("Issuer") + Expand("response_signature") + Expand("Status") + Expand("Assertion") + "</samlp:Response>";
        return blocks["pre"] + response;
    }

    /// <summary>
    /// Replaces the signature markers with the actual signatures (the assertion first, then the response).
    /// A null certificate leaves the element unsigned.
    /// </summary>
    public static string Sign(string xml, X509Certificate2 responseSigner, X509Certificate2 assertionSigner)
    {
        // the root element follows the optional declaration, comments and whitespace
        var xmlStart = System.Text.RegularExpressions.Regex.Match(xml, @"<(?![?!])").Index;
        var prefix = xml[..xmlStart];
        var document = new XmlDocument { PreserveWhitespace = false };
        document.LoadXml(xml[xmlStart..]);
        var root = document.DocumentElement!;

        ReplaceMarker(document, "SIGNATURE-ASSERTION", assertionSigner);
        ReplaceMarker(document, "SIGNATURE-RESPONSE", responseSigner);
        _ = root;

        return prefix + document.OuterXml;
    }

    private static void ReplaceMarker(XmlDocument document, string markerText, X509Certificate2 signer)
    {
        var marker = FindComment(document.DocumentElement!, markerText);
        if (marker is null) return;

        var parent = (XmlElement)marker.ParentNode!;
        if (signer is null)
        {
            parent.RemoveChild(marker);
            return;
        }

        var signature = CreateSignature(document, parent, signer);
        parent.ReplaceChild(document.ImportNode(signature, true), marker);
    }

    private static XmlComment FindComment(XmlNode node, string text)
    {
        foreach (XmlNode child in node.ChildNodes)
        {
            if (child is XmlComment comment && comment.Value == text) return comment;
            var found = child.HasChildNodes ? FindComment(child, text) : null;
            if (found is not null) return found;
        }
        return null;
    }

    /// <summary>
    /// Builds an enveloped signature (RSA-SHA256, exclusive c14n) over the element. When the element has no ID the whole
    /// document is referenced, like xmlsec does when the template has no URI.
    /// </summary>
    public static XmlElement CreateSignature(XmlDocument document, XmlElement element, X509Certificate2 certificate,
        string signatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", string digestMethod = "http://www.w3.org/2001/04/xmlenc#sha256")
    {
        var id = element.GetAttribute("ID");
        var signedXml = new SignedXml(document) { SigningKey = certificate.GetRSAPrivateKey() };
        signedXml.SignedInfo.SignatureMethod = signatureMethod;
        signedXml.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        var reference = new Reference(string.IsNullOrEmpty(id) ? string.Empty : "#" + id) { DigestMethod = digestMethod };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(certificate));
        signedXml.KeyInfo = keyInfo;
        signedXml.ComputeSignature();
        return signedXml.GetXml();
    }
}
