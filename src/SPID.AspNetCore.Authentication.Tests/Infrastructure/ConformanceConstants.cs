namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>Constants of the SPID / CIE technical rules (same values of spid-sp-test, constants.py).</summary>
internal static class ConformanceConstants
{
    public const string SpidExtensionsNamespace = "https://spid.gov.it/saml-extensions";

    public static readonly string[] AllowedBindings =
    [
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
    ];

    public static readonly string[] AllowedSingleLogoutBindings =
    [
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
        "urn:oasis:names:tc:SAML:2.0:bindings:SOAP",
    ];

    public static readonly string[] AllowedNameFormats =
    [
        "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
        "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    ];

    public static readonly string[] AllowedSignatureAlgorithms =
    [
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    ];

    public static readonly string[] AllowedDigestAlgorithms =
    [
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2001/04/xmlenc#sha384",
        "http://www.w3.org/2001/04/xmlenc#sha512",
    ];

    public static readonly string[] SpidAttributes =
    [
        "address", "companyName", "companyFiscalNumber", "countyOfBirth", "dateOfBirth", "digitalAddress", "email",
        "expirationDate", "familyName", "fiscalNumber", "gender", "idCard", "ivaCode", "mobilePhone", "name",
        "placeOfBirth", "registeredOffice", "spidCode", "domicileStreetAddress", "domicilePostalCode",
        "domicileMunicipality", "domicileProvince", "domicileNation",
    ];

    public static readonly string[] CieAttributes = ["dateOfBirth", "familyName", "fiscalNumber", "name"];

    public static readonly string[] FicepMinAttributes = ["fiscalNumber", "spidCode", "name", "familyName", "dateOfBirth"];

    public static readonly string[] FicepFullAttributes = [.. FicepMinAttributes, "placeOfBirth", "address", "gender"];

    public static readonly string[] SpidProfiles =
    [
        "PublicServicesFullAggregator",
        "PublicServicesLightAggregator",
        "PrivateServicesFullAggregator",
        "PrivateServicesLightAggregator",
        "PublicServicesFullOperator",
        "PublicServicesLightOperator",
        "Public",
        "Private",
        "PublicOperator",
    ];

    public const int MinimumCertificateLength = 2048;

    public const string EmailRegex = @"^(\w|\.|_|\-)+[@](\w|_|\-|\.)+[.]\w{2,8}$";

    /// <summary>ISO 8601 date time, as in the SAML messages.</summary>
    public const string UtcRegex = @"^(-?(?:[1-9][0-9]*)?[0-9]{4})-(1[0-2]|0[1-9])-(3[01]|0[1-9]|[12][0-9])T(2[0-3]|[01][0-9]):([0-5][0-9]):([0-5][0-9])(\.[0-9]+)?(Z|[+-](?:2[0-3]|[01][0-9]):[0-5][0-9])?$";

    public const string SpidLevel23Regex = @"(https:\/\/www\.spid\.gov\.it\/)SpidL[2-3]";
    public const string SpidLevelAllRegex = @"(https:\/\/www\.spid\.gov\.it\/)SpidL[1-3]";
}
