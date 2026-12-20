using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;
using System.Xml.XPath;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// The AuthnRequest tests of the SPID validation tool (spid-sp-test, authn_request.py) ported to C#.
/// The request is checked against the metadata of the service provider that sent it.
/// </summary>
internal sealed class SpidAuthnRequestChecker
{
    private readonly XDocument request;
    private readonly XDocument metadata;
    private readonly string requestXml;
    private readonly bool production;
    private readonly XmlNamespaceManager namespaces = new(new NameTable());

    public ConformanceReport Report { get; } = new();

    public SpidAuthnRequestChecker(string requestXml, string metadataXml, bool production = false)
    {
        this.requestXml = requestXml;
        this.production = production;
        request = Strip(XDocument.Parse(requestXml));
        metadata = Strip(XDocument.Parse(metadataXml));
        namespaces.AddNamespace("spid", ConformanceConstants.SpidExtensionsNamespace);
    }

    /// <summary>Removes the namespaces (del_ns): the elements are matched by local name.</summary>
    private static XDocument Strip(XDocument document)
    {
        foreach (var attribute in document.Descendants().Attributes().Where(a => a.IsNamespaceDeclaration && a.Name.LocalName == "xmlns").ToList())
        {
            attribute.Remove();
        }
        foreach (var element in document.Descendants())
        {
            element.Name = element.Name.LocalName;
        }
        return document;
    }

    private XElement Req => request.Root;

    private List<XElement> R(string xpath) => request.XPathSelectElements(xpath, namespaces).ToList();

    private List<XElement> M(string xpath) => metadata.XPathSelectElements(xpath, namespaces).ToList();

    private static bool HasValue(string value) => !string.IsNullOrEmpty(value);

    // ----------------------------------------------------------------------------------------------------- XSD, signature

    public void TestXsd(string xsdDirectory)
    {
        const string message = "The AuthnRequest MUST validate against saml-schema-protocol-2.0.xsd";
        var errors = new List<string>();
        var settings = new XmlReaderSettings { ValidationType = ValidationType.Schema, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, Schemas = SpidMetadataChecker.LoadSchemas(xsdDirectory, "saml-schema-protocol-2.0.xsd") };
        settings.ValidationEventHandler += (_, e) =>
        {
            if (e.Severity == XmlSeverityType.Error) errors.Add(e.Message);
        };
        using (var reader = XmlReader.Create(new StringReader(requestXml), settings))
        {
            while (reader.Read())
            {
            }
        }
        Report.Check(errors.Count == 0, message, string.Empty, string.Join("; ", errors.Take(5)));
    }

    private IEnumerable<X509Certificate2> SigningCertificates()
        => M("//SPSSODescriptor/KeyDescriptor[@use='signing']/KeyInfo/X509Data/X509Certificate")
            .Select(c => X509CertificateLoaderCompat.Load(Convert.FromBase64String(Regex.Replace(c.Value, @"\s", string.Empty))));

    /// <summary>Verifies the signature of the request (POST binding: enveloped signature, Redirect binding: signature of the query string).</summary>
    public void TestXmlDsig(string rawQuery = null, string sigAlg = null, string signature = null)
    {
        const string message = "The AuthnRequest MUST validate against XSD and MUST have a valid signature";
        var certificates = SigningCertificates().ToList();
        if (certificates.Count == 0)
        {
            Report.Check(false, message, string.Empty, "AuthnRequest Signature validation failed: certificates are missing.");
            return;
        }

        var valid = false;
        foreach (var certificate in certificates)
        {
            if (rawQuery is not null)
            {
                var signed = string.Join("&", rawQuery.Split('&').Where(p => !p.StartsWith("Signature=")));
                var hash = (sigAlg ?? string.Empty).Split('-').Last() switch
                {
                    "sha384" => HashAlgorithmName.SHA384,
                    "sha512" => HashAlgorithmName.SHA512,
                    _ => HashAlgorithmName.SHA256,
                };
                using var rsa = certificate.GetRSAPublicKey();
                valid |= rsa is not null && signature is not null
                    && rsa.VerifyData(Encoding.UTF8.GetBytes(signed), Convert.FromBase64String(signature), hash, RSASignaturePadding.Pkcs1);
            }
            else
            {
                var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
                document.LoadXml(requestXml);
                var signatures = document.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl);
                if (signatures.Count == 1)
                {
                    var signedXml = new SignedXml(document);
                    signedXml.LoadXml((XmlElement)signatures[0]);
                    valid |= signedXml.CheckSignature(certificate, true);
                }
            }
        }
        Report.Check(valid, "AuthnRequest Signature validation", string.Empty, message);
    }

    // ----------------------------------------------------------------------------------------------------- elements

    public void TestAuthnRequest()
    {
        var requests = R("/AuthnRequest");
        Report.Check(requests.Count == 1, "One AuthnRequest element MUST be present", "2.1.0");
        if (requests.Count != 1)
        {
            return;
        }

        foreach (var name in new[] { "ID", "Version", "IssueInstant", "Destination" })
        {
            var value = Req.Attribute(name)?.Value;
            Report.Check(Req.Attribute(name) is not null, $"The {name} attribute MUST be present", "2.1.1");
            switch (name)
            {
                case "ID":
                    Report.Check(HasValue(value), $"The {name} attribute MUST have a value", "2.1.2");
                    break;
                case "Version":
                    Report.Check(value == "2.0", $"The {name} attribute MUST be 2.0", "2.1.4", value);
                    break;
                case "IssueInstant":
                    Report.Check(HasValue(value), $"The {name} attribute MUST have a value", "2.1.5");
                    Report.Check(value is not null && Regex.IsMatch(value, ConformanceConstants.UtcRegex), $"The {name} attribute MUST be a valid UTC string", "2.1.6", value);
                    break;
                case "Destination":
                    Report.Check(HasValue(value), $"The {name} attribute MUST have a value", "2.1.7");
                    if (production)
                    {
                        Report.Check(Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort, $"The {name} attribute MUST be a valid HTTPS url without custom ports", "2.1.8", value);
                    }
                    break;
            }
        }

        Report.Check(Req.Attribute("IsPassive") is null, "The IsPassive attribute MUST not be present - TR pag. 9", "2.1.9");
    }

    public void TestAuthnRequestSpid()
    {
        var levels = R("//RequestedAuthnContext/AuthnContextClassRef");
        if (levels.Count > 0 && Regex.IsMatch(levels[0].Value, ConformanceConstants.SpidLevel23Regex))
        {
            Report.Check(Req.Attribute("ForceAuthn") is not null, "The ForceAuthn attribute MUST be present if SPID level > 1", "2.1.10");
            var force = Req.Attribute("ForceAuthn")?.Value;
            if (force is not null)
            {
                Report.Check(force is "true" or "1", "The ForceAuthn attribute MUST be true or 1 - TR pag. 8", "2.1.11", force);
            }
        }

        // AssertionConsumerServiceIndex, or the URL and binding
        var index = Req.Attribute("AssertionConsumerServiceIndex")?.Value;
        var services = M("//EntityDescriptor/SPSSODescriptor/AssertionConsumerService");
        if (index is not null)
        {
            Report.Check(services.Any(s => s.Attribute("index")?.Value == index), "The AssertionConsumerServiceIndex attribute MUST be equal to an AssertionConsumerService index", "2.1.12", index);
            Report.Check(int.TryParse(index, out var parsed) && parsed >= 0, "The AssertionConsumerServiceIndex attribute MUST be >= 0", "2.1.14", index);
        }
        else
        {
            foreach (var name in new[] { "AssertionConsumerServiceURL", "ProtocolBinding" })
            {
                var value = Req.Attribute(name)?.Value;
                Report.Check(value is not null, $"The {name} attribute MUST be present", "2.1.15");
                Report.Check(HasValue(value), $"The {name} attribute MUST have a value", "2.1.16");
                if (name == "AssertionConsumerServiceURL")
                {
                    Report.Check(services.Any(s => s.Attribute("Location")?.Value == value), $"The {name} attribute MUST be equal to an AssertionConsumerService Location", "2.1.19", value);
                    if (production)
                    {
                        Report.Check(Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort, $"The {name} attribute MUST be a valid HTTPS url without custom ports", "2.1.17", value);
                    }
                }
                else
                {
                    const string expected = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
                    Report.Check(value == expected, $"The {name} attribute MUST be {expected}", "2.1.21", value);
                }
            }
        }

        const string attribute = "AttributeConsumingServiceIndex";
        var consuming = Req.Attribute(attribute)?.Value;
        if (consuming is not null)
        {
            Report.Check(HasValue(consuming), $"The {attribute} attribute MUST have a value", "2.1.23");
            Report.Check(int.TryParse(consuming, out var parsed) && parsed >= 0, $"The {attribute} attribute MUST be >= 0", "2.1.24", consuming);
            var indexes = M("//EntityDescriptor/SPSSODescriptor/AttributeConsumingService").Select(s => s.Attribute("index")?.Value);
            Report.Check(indexes.Contains(consuming), $"The {attribute} attribute MUST be equal to an AttributeConsumingService index", "2.1.25", consuming);
        }
    }

    public void TestSubject()
    {
        var subjects = R("//AuthnRequest/Subject");
        if (subjects.Count == 0)
        {
            return;
        }

        Report.Check(subjects.Count == 1, "Only one Subject element can be present", "2.2.0");
        var nameIds = subjects[0].XPathSelectElements("./NameID").ToList();
        Report.Check(nameIds.Count == 1, "One NameID element in Subject element MUST be present", "2.2.1");
        if (nameIds.Count == 1)
        {
            foreach (var name in new[] { "Format", "NameQualifier" })
            {
                Report.Check(nameIds[0].Attribute(name) is not null, $"The {name} attribute MUST be present", "2.2.2");
                Report.Check(HasValue(nameIds[0].Attribute(name)?.Value), $"The {name} attribute MUST have a value", "2.2.3");
            }
            Report.Check(nameIds[0].Attribute("Format")?.Value == "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "The Format attribute MUST be urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "2.2.4");
        }
    }

    public void TestIssuer()
    {
        var issuers = R("//AuthnRequest/Issuer");
        Report.Check(issuers.Count == 1, "One Issuer element MUST be present", "2.3.0");
        if (issuers.Count != 1)
        {
            return;
        }

        var issuer = issuers[0];
        Report.Check(HasValue(issuer.Value), "The Issuer element MUST have a value", "2.3.1");
        var entityId = M("//EntityDescriptor").FirstOrDefault()?.Attribute("entityID")?.Value;
        Report.Check(issuer.Value == entityId, "The Issuer's value MUST be equal to entityID", "2.3.2", $"{issuer.Value} != {entityId}");

        foreach (var name in new[] { "Format", "NameQualifier" })
        {
            Report.Check(issuer.Attribute(name) is not null, $"The {name} attribute MUST be present", "2.3.3");
            Report.Check(HasValue(issuer.Attribute(name)?.Value), $"The {name} attribute MUST have a value", "2.3.4");
        }
        const string format = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
        Report.Check(issuer.Attribute("Format")?.Value == format, $"The Format attribute MUST be {format}", "2.3.5");
        Report.Check(issuer.Attribute("NameQualifier")?.Value == entityId, "The NameQualifier attribute MUST be equal to the entityID", "2.3.6");
    }

    public void TestNameIDPolicy()
    {
        var policies = R("//AuthnRequest/NameIDPolicy");
        Report.Check(policies.Count == 1, "One NameIDPolicy element MUST be present", "2.4.0");
        if (policies.Count != 1)
        {
            return;
        }

        Report.Check(policies[0].Attribute("Format") is not null, "The Format attribute MUST be present", "2.4.1");
        Report.Check(HasValue(policies[0].Attribute("Format")?.Value), "The Format attribute MUST have a value", "2.4.2");
        const string format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
        Report.Check(policies[0].Attribute("Format")?.Value == format, $"The Format attribute MUST be {format}", "2.4.3");
        Report.Check(policies[0].Attribute("AllowCreate") is null, "The AllowCreate attribute MUST not be present", "2.4.4");
    }

    public void TestConditions()
    {
        var conditions = R("//AuthnRequest/Conditions");
        if (conditions.Count == 0)
        {
            return;
        }

        Report.Check(conditions.Count == 1, "Only one Conditions element is allowed", "2.5.0");
        foreach (var name in new[] { "NotBefore", "NotOnOrAfter" })
        {
            var value = conditions[0].Attribute(name)?.Value;
            Report.Check(value is not null, $"The {name} attribute MUST be present", "2.5.1");
            Report.Check(HasValue(value), $"The {name} attribute MUST have a value", "2.5.2");
            Report.Check(value is not null && Regex.IsMatch(value, ConformanceConstants.UtcRegex), $"The {name} attribute MUST have a valid UTC string", "2.5.3", value);
        }
    }

    public void TestRequestedAuthnContext()
    {
        var contexts = R("//AuthnRequest/RequestedAuthnContext");
        Report.Check(contexts.Count == 1, "Only one RequestedAuthnContext element MUST be present", "2.6.0");
        if (contexts.Count != 1)
        {
            return;
        }

        var comparison = contexts[0].Attribute("Comparison")?.Value;
        Report.Check(comparison is not null, "The Comparison attribute MUST be present", "2.6.1");
        Report.Check(HasValue(comparison), "The Comparison attribute MUST have a value", "2.6.2");
        Report.Check(comparison is "exact" or "minimum" or "better" or "maximum", "The Comparison attribute MUST be one of [exact, minimum, better, maximum]", "2.6.3", comparison);

        var references = contexts[0].XPathSelectElements("./AuthnContextClassRef").ToList();
        Report.Check(references.Count == 1, "Only one AuthnContexClassRef element MUST be present", "2.6.4");
        if (references.Count == 1)
        {
            Report.Check(HasValue(references[0].Value), "The AuthnContexClassRef element MUST have a value", "2.6.5");
            Report.Check(Regex.IsMatch(references[0].Value, ConformanceConstants.SpidLevelAllRegex), "The AuthnContextClassRef element MUST have a valid SPID level", "2.6.6", references[0].Value);
        }
    }

    public void TestSignature()
    {
        var signatures = R("//AuthnRequest/Signature");
        Report.Check(signatures.Count == 1, "The Signature element MUST be present", "2.7.0");
        if (signatures.Count != 1)
        {
            return;
        }

        var method = signatures[0].XPathSelectElements("./SignedInfo/SignatureMethod").FirstOrDefault();
        Report.Check(method is not null, "The SignatureMethod element MUST be present", "2.7.1");
        if (method is not null)
        {
            Report.Check(method.Attribute("Algorithm") is not null, "The Algorithm attribute MUST be present in SignatureMethod element", "2.7.2");
            Report.Check(ConformanceConstants.AllowedSignatureAlgorithms.Contains(method.Attribute("Algorithm")?.Value), "The signature algorithm MUST be valid", "2.7.3", method.Attribute("Algorithm")?.Value);
        }

        var digest = signatures[0].XPathSelectElements("./SignedInfo/Reference/DigestMethod").FirstOrDefault();
        Report.Check(digest is not null, "The DigestMethod element MUST be present", "2.7.4");
        if (digest is not null)
        {
            Report.Check(digest.Attribute("Algorithm") is not null, "The Algorithm attribute MUST be present in DigestMethod element", "2.7.5");
            Report.Check(ConformanceConstants.AllowedDigestAlgorithms.Contains(digest.Attribute("Algorithm")?.Value), "The digest algorithm MUST be valid", "2.7.6", digest.Attribute("Algorithm")?.Value);
        }

        // the signature has to refer to the request itself
        var uri = signatures[0].XPathSelectElements("./SignedInfo/Reference").FirstOrDefault()?.Attribute("URI")?.Value;
        Report.Check(uri == "#" + Req.Attribute("ID")?.Value, "The signature MUST refer to the AuthnRequest ID", "2.7.7", uri);
    }

    /// <summary>The signature algorithm declared by the query string of the Redirect binding.</summary>
    public void TestRedirectSignatureAlgorithm(string sigAlg)
        => Report.Check(ConformanceConstants.AllowedSignatureAlgorithms.Contains(sigAlg), "The SigAlg parameter MUST be one of the allowed signature algorithms", "2.7.3", sigAlg);

    public void TestRelayState(string relayState)
    {
        if (string.IsNullOrEmpty(relayState))
        {
            Report.Check(false, "RelayState is missing", string.Empty, "Missing RelayState");
            return;
        }
        Report.Check(!relayState.Contains("http"), "RelayState MUST not be immediately intelligible", "2.8.0", relayState);
    }

    public void ProfileSaml2Core(string xsdDirectory)
    {
        TestXsd(xsdDirectory);
        TestAuthnRequest();
        TestSubject();
        TestIssuer();
        TestConditions();
    }

    public void ProfileSpidSp(string xsdDirectory, string relayState)
    {
        ProfileSaml2Core(xsdDirectory);
        TestAuthnRequestSpid();
        TestNameIDPolicy();
        TestRequestedAuthnContext();
        TestRelayState(relayState);
    }
}
