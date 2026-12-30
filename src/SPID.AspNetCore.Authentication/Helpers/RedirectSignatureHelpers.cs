using SPID.AspNetCore.Authentication.Models;
using Microsoft.AspNetCore.WebUtilities;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SPID.AspNetCore.Authentication.Helpers
{
    /// <summary>
    /// Signature of the messages received with the HTTP-Redirect binding (SAML 2.0 Bindings, 3.4.4.1): it is not inside the XML
    /// message, but in the SigAlg and Signature parameters of the query string.
    /// </summary>
    internal static class RedirectSignatureHelpers
    {
        /// <summary>
        /// Verifies the signature of a SAMLResponse received in the query string.
        /// </summary>
        /// <param name="queryString">The query string as it was received: the signature is computed on the values still encoded,
        /// and encoding them again could give a different text.</param>
        /// <param name="certificates">The signing certificates of the identity provider.</param>
        /// <param name="options">The signature validation options.</param>
        internal static bool VerifyResponse(string queryString, IEnumerable<X509Certificate2> certificates, SignatureValidationOptions options = null)
        {
            options ??= new SignatureValidationOptions();

            try
            {
                // read in the same way as Request.Query, from which the message is taken: the names are decoded and their case is ignored
                var parameters = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var pair in new QueryStringEnumerable(queryString))
                {
                    var name = pair.DecodeName().ToString();
                    if (!parameters.TryGetValue(name, out var values))
                    {
                        parameters[name] = values = new List<string>();
                    }
                    values.Add(pair.EncodedValue.ToString());
                }

                // a repeated parameter is ambiguous: the value verified here could be different from the value used
                var response = parameters["SAMLResponse"].Single();
                var relayState = parameters.TryGetValue("RelayState", out var relayStates) ? relayStates.Single() : null;
                var signatureAlgorithm = parameters["SigAlg"].Single();
                var signature = Convert.FromBase64String(WebUtility.UrlDecode(parameters["Signature"].Single()));

                var algorithm = WebUtility.UrlDecode(signatureAlgorithm);
                if (!options.AllowedSignatureAlgorithms.Contains(algorithm) || GetHashAlgorithm(algorithm) is not { } hashAlgorithm)
                {
                    return false;
                }

                var signedText = Encoding.UTF8.GetBytes($"SAMLResponse={response}"
                    + (relayState is null ? string.Empty : $"&RelayState={relayState}")
                    + $"&SigAlg={signatureAlgorithm}");

                return certificates.Any(certificate =>
                {
                    using var rsa = certificate.GetRSAPublicKey();
                    return rsa is not null && rsa.VerifyData(signedText, signature, hashAlgorithm, RSASignaturePadding.Pkcs1);
                });
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static HashAlgorithmName? GetHashAlgorithm(string signatureAlgorithm) => signatureAlgorithm switch
        {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => HashAlgorithmName.SHA256,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => HashAlgorithmName.SHA384,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => HashAlgorithmName.SHA512,
            _ => null
        };
    }
}
