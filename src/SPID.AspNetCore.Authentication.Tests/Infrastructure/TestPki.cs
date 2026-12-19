using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// Self-signed certificates generated at runtime: no key material is stored in the repository.
/// </summary>
internal static class TestPki
{
    private static readonly Lazy<X509Certificate2> idp = new(() => Create("CN=spid-test-idp"));
    private static readonly Lazy<X509Certificate2> sp = new(() => Create("CN=spid-test-sp"));
    private static readonly Lazy<X509Certificate2> attacker = new(() => Create("CN=spid-test-attacker"));

    /// <summary>The certificate registered for the test identity provider.</summary>
    public static X509Certificate2 Idp => idp.Value;

    /// <summary>The certificate of the service provider under test (signs the requests and the metadata).</summary>
    public static X509Certificate2 Sp => sp.Value;

    /// <summary>A certificate that is not registered anywhere.</summary>
    public static X509Certificate2 Attacker => attacker.Value;

    public static string Base64(X509Certificate2 certificate) => Convert.ToBase64String(certificate.RawData);

    public static X509Certificate2 Create(string subject, int keySize = 3072, HashAlgorithmName? hash = null, DateTimeOffset? notAfter = null)
    {
        using var rsa = RSA.Create(keySize);
        var request = new CertificateRequest(subject, rsa, hash ?? HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), notAfter ?? DateTimeOffset.UtcNow.AddDays(365));
        // export/import so that the private key is available on every platform (the key created in memory is ephemeral)
        var pfx = created.Export(X509ContentType.Pfx, "test");
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12(pfx, "test", X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
#else
        return new X509Certificate2(pfx, "test", X509KeyStorageFlags.Exportable);
#endif
    }
}
