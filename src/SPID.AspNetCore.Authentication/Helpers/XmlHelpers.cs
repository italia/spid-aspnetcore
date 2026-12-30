using SPID.AspNetCore.Authentication.Exceptions;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Resources;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.Serialization;

namespace SPID.AspNetCore.Authentication.Helpers
{
    internal static class XmlHelpers
    {
        /// <summary>
        /// Signs the XML document.
        /// </summary>
        /// <param name="doc">The document.</param>
        /// <param name="certificate">The certificate.</param>
        /// <param name="referenceUri">The reference URI.</param>
        /// <param name="signatureMethod">The signature method.</param>
        /// <param name="digestMethod">The digest method.</param>
        /// <returns></returns>
        /// <exception cref="FieldAccessException"></exception>
        internal static XmlElement SignXMLDoc(XmlDocument doc,
            X509Certificate2 certificate,
            string referenceUri,
            string signatureMethod,
            string digestMethod)
        {
            BusinessValidation.ValidationNotNull(doc, new SpidException(ErrorLocalization.GenericMessage, ErrorLocalization.XmlDocNull, SpidErrorCode.XmlDocNull));
            BusinessValidation.ValidationNotNull(certificate, new SpidException(ErrorLocalization.GenericMessage, ErrorLocalization.CertificateNull, SpidErrorCode.CertificateNull));
            BusinessValidation.ValidationNotNullNotWhitespace(referenceUri, new SpidException(ErrorLocalization.GenericMessage, ErrorLocalization.ReferenceUriNullOrWhitespace, SpidErrorCode.ReferenceUriNullOrWhitespace));

            AsymmetricAlgorithm privateKey;

            try
            {
                privateKey = certificate.GetRSAPrivateKey();
            }
            catch (Exception ex)
            {
                throw new SpidException(ErrorLocalization.PrivateKeyNotFound, ex.Message, SpidErrorCode.CertificatePrivateKeyNotFound, ex);
            }

            SignedXml signedXml = new SignedXml(doc)
            {
                SigningKey = privateKey
            };

            signedXml.SignedInfo.SignatureMethod = signatureMethod;
            signedXml.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;

            Reference reference = new Reference
            {
                DigestMethod = digestMethod,
                Uri = "#" + referenceUri
            };
            reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
            reference.AddTransform(new XmlDsigExcC14NTransform());
            signedXml.AddReference(reference);

            KeyInfo keyInfo = new KeyInfo();
            keyInfo.AddClause(new KeyInfoX509Data(certificate));
            signedXml.KeyInfo = keyInfo;
            signedXml.ComputeSignature();

            return signedXml.GetXml();
        }

        /// <summary>
        /// Verifies the signature.
        /// </summary>
        /// <param name="signedDocument">The signed document.</param>
        /// <param name="xmlMetadata">The XML metadata.</param>
        /// <returns></returns>
        internal static bool VerifySignature(XmlDocument signedDocument, IdentityProvider? identityProvider = null, SignatureValidationOptions? options = null)
        {
            BusinessValidation.Argument(signedDocument, string.Format(ErrorLocalization.ParameterCantNullOrEmpty, nameof(signedDocument)));
            options ??= new SignatureValidationOptions();

            try
            {
                if (options.EnforceSignatureReferenceBinding && !HasValidSignatureStructure(signedDocument))
                {
                    return false;
                }

                XmlNodeList signatureNodes = signedDocument.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl);

                if (signatureNodes.Count == 0)
                {
                    return false;
                }

                if (identityProvider is not null)
                {
                    return identityProvider.X509SigningCertificates
                        .Any(certificate => VerifyAllSignatures(signedDocument, signatureNodes, options, X509Helpers.LoadCertificate(Convert.FromBase64String(certificate))));
                }
                else
                {

                    return VerifyAllSignatures(signedDocument, signatureNodes, options);
                }
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>
        /// Counts the elements using each ID, also with the other spellings recognized by SignedXml.
        /// An element is counted once for each different value.
        /// </summary>
        private static System.Collections.Generic.Dictionary<string, int> CountIds(XmlDocument document)
        {
            var ids = new System.Collections.Generic.Dictionary<string, int>(StringComparer.Ordinal);
            foreach (XmlElement element in document.GetElementsByTagName("*"))
            {
                foreach (var value in new[] { element.GetAttribute("ID"), element.GetAttribute("Id"), element.GetAttribute("id") }.Distinct())
                {
                    if (value.Length > 0)
                        ids[value] = ids.TryGetValue(value, out var found) ? found + 1 : 1;
                }
            }
            return ids;
        }

        /// <summary>
        /// Loads the signature in the SignedXml. Some tools (xmlsec1 with a template, for instance) leave the X509Certificate
        /// of the KeyInfo empty, and SignedXml cannot load a signature that contains an empty certificate. That KeyInfo is not
        /// needed when the signature is verified with the certificate of the identity provider, so it is detached from the
        /// message only while the signature is read, and put back in its place before the digests are computed (the digest of
        /// the Response includes the signature of the Assertion, KeyInfo included).
        /// </summary>
        private static void LoadSignature(SignedXml signedXml, XmlElement signatureElement)
        {
            var detached = new List<(XmlNode Parent, XmlNode? Next, XmlNode Node)>();
            foreach (var keyInfo in signatureElement.ChildNodes.Cast<XmlNode>()
                .OfType<XmlElement>()
                .Where(e => e.LocalName == "KeyInfo" && e.NamespaceURI == SignedXml.XmlDsigNamespaceUrl)
                .Where(e => e.GetElementsByTagName("X509Certificate", SignedXml.XmlDsigNamespaceUrl).Cast<XmlElement>().Any(c => string.IsNullOrWhiteSpace(c.InnerText)))
                .ToList())
            {
                detached.Add((signatureElement, keyInfo.NextSibling, keyInfo));
                signatureElement.RemoveChild(keyInfo);
            }

            try
            {
                signedXml.LoadXml(signatureElement);
            }
            finally
            {
                for (var i = detached.Count - 1; i >= 0; i--)
                {
                    detached[i].Parent.InsertBefore(detached[i].Node, detached[i].Next);
                }
            }
        }

        private static bool VerifyAllSignatures(XmlDocument signedDocument, XmlNodeList signatureNodes, SignatureValidationOptions options, X509Certificate2? publicMetadataCert = null)
        {
            bool internalResult = true;
            foreach (var signatureNode in signatureNodes)
            {
                SignedXml signedXml = new(signedDocument);
                LoadSignature(signedXml, (XmlElement)signatureNode);
                if (!UsesAllowedAlgorithms(signedXml, options))
                {
                    return false;
                }
                internalResult &= publicMetadataCert is null
                    ? signedXml.CheckSignature()
                    : signedXml.CheckSignature(publicMetadataCert, true);
                // the message is rejected anyway: verifying the other signatures would only give an attacker more work to ask for
                if (!internalResult)
                {
                    return false;
                }
            }

            return internalResult;
        }

        /// <summary>
        /// Loads an XML message received from a remote party. DTDs are prohibited and no external resource is resolved,
        /// as SAML messages must not contain a DOCTYPE (protection from entity expansion and XXE attacks).
        /// </summary>
        internal static XmlDocument LoadXmlSecure(string xml)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var stringReader = new System.IO.StringReader(xml);
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var doc = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };
            doc.Load(xmlReader);
            return doc;
        }

        private const string SamlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";

        /// <summary>
        /// Checks that the signature uses only the algorithms allowed by the options.
        /// </summary>
        private static bool UsesAllowedAlgorithms(SignedXml signedXml, SignatureValidationOptions options)
        {
            if (!options.AllowedSignatureAlgorithms.Contains(signedXml.SignatureMethod ?? string.Empty))
                return false;

            foreach (Reference reference in signedXml.SignedInfo.References)
            {
                if (!options.AllowedDigestAlgorithms.Contains(reference.DigestMethod ?? string.Empty))
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Checks the structure of the signatures of a SAML message (protection from XML signature wrapping):
        /// every Assertion must be a direct child of the root element and carry a signature that is its direct child and references its ID; there
        /// are no other signatures; the IDs referenced are unique in the document.
        /// </summary>
        private static bool HasValidSignatureStructure(XmlDocument document)
        {
            var root = document.DocumentElement;
            if (root is null)
                return false;

            var signatures = document.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl).Cast<XmlElement>().ToList();
            if (signatures.Count == 0)
                return false;

            // counted once for the whole message: a scan for each signature would take quadratic time
            var ids = CountIds(document);

            var signedElements = new System.Collections.Generic.HashSet<XmlElement>();
            foreach (var signature in signatures)
            {
                if (signature.ParentNode is not XmlElement parent)
                    return false;

                var isRoot = ReferenceEquals(parent, root);
                var isAssertion = parent.LocalName == "Assertion"
                    && parent.NamespaceURI == SamlAssertionNamespace
                    && ReferenceEquals(parent.ParentNode, root);
                if (!isRoot && !isAssertion)
                    return false;

                // one signature per signed element
                if (!signedElements.Add(parent))
                    return false;

                var id = parent.GetAttribute("ID");
                if (string.IsNullOrEmpty(id))
                    return false;

                // exactly one Reference, pointing to the parent element
                var references = signature.ChildNodes.Cast<XmlNode>()
                    .OfType<XmlElement>()
                    .Where(e => e.LocalName == "SignedInfo" && e.NamespaceURI == SignedXml.XmlDsigNamespaceUrl)
                    .SelectMany(e => e.ChildNodes.Cast<XmlNode>().OfType<XmlElement>())
                    .Where(e => e.LocalName == "Reference" && e.NamespaceURI == SignedXml.XmlDsigNamespaceUrl)
                    .ToList();
                if (references.Count != 1 || references[0].GetAttribute("URI") != "#" + id)
                    return false;

                // the ID must not be used by any other element
                if (!ids.TryGetValue(id, out var count) || count != 1)
                    return false;
            }

            // every Assertion must be a direct child of the root and signed
            var assertions = document.GetElementsByTagName("Assertion", SamlAssertionNamespace);
            foreach (XmlElement assertion in assertions)
            {
                if (!ReferenceEquals(assertion.ParentNode, root) || !signedElements.Contains(assertion))
                    return false;
            }

            // a message without assertions (e.g. LogoutResponse) must be signed on the root
            return assertions.Count > 0 || signedElements.Contains(root);
        }

        private static readonly ConcurrentDictionary<Type, XmlSerializer> serializers = new();

        public static XmlElement SerializeInternalExtensionToXmlElement(object o, string namespacePrefix, string xmlNamespace)
        {
            XmlDocument doc = SerializeExtensionToXmlElementInternal(o, namespacePrefix, xmlNamespace);

            return doc.DocumentElement.FirstChild as XmlElement;
        }

        public static XmlElement SerializeExtensionToXmlElement(object o, string namespacePrefix, string xmlNamespace)
        {
            XmlDocument doc = SerializeExtensionToXmlElementInternal(o, namespacePrefix, xmlNamespace);

            return doc.DocumentElement;
        }

        private static XmlDocument SerializeExtensionToXmlElementInternal(object o, string namespacePrefix, string xmlNamespace)
        {
            XmlDocument doc = new XmlDocument();

            using (XmlWriter writer = doc.CreateNavigator().AppendChild())
            {
                var ns = new XmlSerializerNamespaces();
                ns.Add(namespacePrefix, xmlNamespace);
                new XmlSerializer(o.GetType()).Serialize(writer, o, ns);
            }

            return doc;
        }
    }
}
