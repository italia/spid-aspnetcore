using System.Collections.Generic;

namespace SPID.AspNetCore.Authentication.Models
{
    /// <summary>
    /// Options for the validation of the XML signatures of the messages received from the identity provider.
    /// </summary>
    public class SignatureValidationOptions
    {
        /// <summary>
        /// Signature algorithms accepted by default (RSA with SHA-256, SHA-384 and SHA-512).
        /// </summary>
        public static readonly IReadOnlyList<string> DefaultSignatureAlgorithms = new[]
        {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
        };

        /// <summary>
        /// Digest algorithms accepted by default (SHA-256, SHA-384 and SHA-512).
        /// </summary>
        public static readonly IReadOnlyList<string> DefaultDigestAlgorithms = new[]
        {
            "http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2001/04/xmldsig-more#sha384",
            "http://www.w3.org/2001/04/xmlenc#sha512"
        };

        /// <summary>
        /// Gets or sets the signature algorithms (SignatureMethod URIs) accepted when validating the signature of a message.
        /// Defaults to RSA with SHA-256, SHA-384 and SHA-512. Weaker algorithms (e.g. SHA-1) should not be added.
        /// </summary>
        public ICollection<string> AllowedSignatureAlgorithms { get; set; } = new List<string>(DefaultSignatureAlgorithms);

        /// <summary>
        /// Gets or sets the digest algorithms (DigestMethod URIs) accepted when validating the signature of a message.
        /// Defaults to SHA-256, SHA-384 and SHA-512.
        /// </summary>
        public ICollection<string> AllowedDigestAlgorithms { get; set; } = new List<string>(DefaultDigestAlgorithms);

        /// <summary>
        /// Gets or sets a value indicating whether the structure of the signatures is checked: the Response must be signed
        /// with a signature that is a direct child of the Response and references its ID, each Assertion must be a direct child
        /// of the Response and signed with a signature that references its ID, and the IDs referenced must be unique in the
        /// document. This protects from XML signature wrapping attacks. Defaults to true.
        /// </summary>
        public bool EnforceSignatureReferenceBinding { get; set; } = true;
    }
}
