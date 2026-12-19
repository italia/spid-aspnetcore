using System.Xml;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// XML signature wrapping (XSW) and XSLT attacks, ported from spid-sp-test (responses/response_wraps.py).
/// Every wrapper receives a correctly signed response and returns the manipulated message. Namespaces are kept,
/// so that the message is still a well formed SAML response: the attack is meaningful and a service provider can only
/// reject it because of the signature handling.
/// </summary>
internal static class ResponseWrappers
{
    private static string RandomId() => "_" + Guid.NewGuid();

    private static XmlDocument Load(string xml)
    {
        var document = new XmlDocument { PreserveWhitespace = false };
        document.LoadXml(xml);
        return document;
    }

    private static XmlElement Child(XmlElement parent, string localName) =>
        parent.ChildNodes.OfType<XmlElement>().First(e => e.LocalName == localName);

    private static XmlElement CloneWithoutSignature(XmlElement assertion)
    {
        var clone = (XmlElement)assertion.CloneNode(true);
        clone.RemoveChild(Child(clone, "Signature"));
        return clone;
    }

    /// <summary>Inserts the node so that it becomes the child element at the given position (comments are not counted).</summary>
    private static void InsertAt(XmlElement parent, int elementIndex, XmlNode node)
    {
        var elements = parent.ChildNodes.OfType<XmlElement>().ToList();
        if (elementIndex >= elements.Count)
        {
            parent.AppendChild(node);
        }
        else
        {
            parent.InsertBefore(node, elements[elementIndex]);
        }
    }

    public static string Xsw1(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        var signature = Child(response, "Signature");
        response.RemoveChild(signature);

        // the whole (unsigned) response is placed inside the signature
        var wrapped = (XmlElement)signature.CloneNode(true);
        wrapped.AppendChild(response.CloneNode(true));
        InsertAt(response, 1, wrapped);

        var assertion = Child(response, "Assertion");
        assertion.RemoveChild(Child(assertion, "Signature"));
        response.SetAttribute("ID", RandomId());
        return doc.OuterXml;
    }

    public static string Xsw2(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        var signature = Child(response, "Signature");
        response.RemoveChild(signature);

        var copy = response.CloneNode(true);
        InsertAt(response, 2, copy);
        InsertAt(response, 3, signature);

        var evilAssertion = response.ChildNodes.OfType<XmlElement>().Last(e => e.LocalName == "Assertion");
        evilAssertion.SetAttribute("ID", RandomId());
        evilAssertion.RemoveChild(Child(evilAssertion, "Signature"));
        response.SetAttribute("ID", RandomId());
        return doc.OuterXml;
    }

    public static string Xsw3(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var evil = CloneWithoutSignature(Child(response, "Assertion"));
        evil.SetAttribute("ID", RandomId());
        InsertAt(response, 2, evil);
        return doc.OuterXml;
    }

    public static string Xsw4(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var assertion = Child(response, "Assertion");
        response.RemoveChild(assertion);
        var evil = CloneWithoutSignature(assertion);
        evil.SetAttribute("ID", RandomId());
        evil.AppendChild(assertion);
        response.AppendChild(evil);
        return doc.OuterXml;
    }

    public static string Xsw5(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var assertion = Child(response, "Assertion");
        response.RemoveChild(assertion);
        var copy = CloneWithoutSignature(assertion);

        assertion.SetAttribute("ID", RandomId());
        InsertAt(response, 3, copy);
        InsertAt(response, 2, assertion);
        return doc.OuterXml;
    }

    public static string Xsw6(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var assertion = Child(response, "Assertion");
        response.RemoveChild(assertion);
        var copy = CloneWithoutSignature(assertion);

        assertion.SetAttribute("ID", RandomId());
        Child(assertion, "Signature").AppendChild(copy);
        InsertAt(response, 2, assertion);
        return doc.OuterXml;
    }

    public static string Xsw7(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var copy = CloneWithoutSignature(Child(response, "Assertion"));
        var extensions = doc.CreateElement("samlp", "Extensions", SamlResponseBuilder.Samlp);
        extensions.AppendChild(copy);
        InsertAt(response, 1, extensions);
        return doc.OuterXml;
    }

    public static string Xsw8(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        response.RemoveChild(Child(response, "Signature"));

        var assertion = Child(response, "Assertion");
        var copy = CloneWithoutSignature(assertion);
        var obj = doc.CreateElement("ds", "Object", SamlResponseBuilder.Ds);
        obj.AppendChild(copy);
        Child(assertion, "Signature").AppendChild(obj);
        return doc.OuterXml;
    }

    /// <summary>Adds an XSLT transform (external resource access) to the signature of the response.</summary>
    public static string Xslt(string xml)
    {
        var doc = Load(xml);
        var response = doc.DocumentElement!;
        var transforms = Child(Child(Child(Child(response, "Signature"), "SignedInfo"), "Reference"), "Transforms");

        var transform = doc.CreateElement("ds", "Transform", SamlResponseBuilder.Ds);
        transform.InnerXml = "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
            + "<xsl:template match=\"doc\"><xsl:variable name=\"exploitURL\" select=\"'http://localhost:19000/#!/auth'\" />"
            + "<xsl:value-of select=\"unparsed-text($exploitURL)\" /></xsl:template></xsl:stylesheet>";
        transforms.InsertBefore(transform, transforms.FirstChild);
        return doc.OuterXml;
    }
}
