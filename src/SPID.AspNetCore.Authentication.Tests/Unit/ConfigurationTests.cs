using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using SPID.AspNetCore.Authentication.Exceptions;
using SPID.AspNetCore.Authentication.Helpers;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

/// <summary>The binding of the "Spid" section of the configuration to the options.</summary>
public class ConfigurationTests : IDisposable
{
    private readonly string directory = Path.Combine(Path.GetTempPath(), "spid-tests-" + Guid.NewGuid());

    public ConfigurationTests() => Directory.CreateDirectory(directory);

    public void Dispose() => Directory.Delete(directory, true);

    private static IConfiguration Build(Dictionary<string, string> values)
        => new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static byte[] Pfx(string password) => TestPki.Sp.Export(X509ContentType.Pfx, password);

    [Fact]
    public void Empty_configuration_uses_the_defaults()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build([]));

        Assert.False(options.IsStagingValidatorEnabled);
        Assert.False(options.IsLocalValidatorEnabled);
        Assert.False(options.AllowUnsolicitedLogins);
        Assert.True(options.SkipUnrecognizedRequests);
        Assert.True(options.CacheIdpMetadata);
        Assert.Equal(1440, options.IdpMetadataCacheDurationInMinutes);
        Assert.Equal(10, options.ClockSkewToleranceInSeconds);
        Assert.Equal(2, options.SecurityLevel);
        Assert.Equal(RequestMethod.Post, options.RequestMethod);
        Assert.Equal("it", options.DefaultLanguage);
        Assert.Empty(options.IdentityProviders);
        Assert.Null(options.Certificate);
        Assert.True(options.SignatureValidation.EnforceSignatureReferenceBinding);
    }

    [Fact]
    public void Values_of_the_section_are_read()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:EntityId"] = "https://sp.test/",
            ["Spid:IsStagingValidatorEnabled"] = "true",
            ["Spid:IsLocalValidatorEnabled"] = "true",
            ["Spid:AllowUnsolicitedLogins"] = "true",
            ["Spid:AssertionConsumerServiceURL"] = "https://sp.test/signin-spid",
            ["Spid:AssertionConsumerServiceIndex"] = "3",
            ["Spid:AttributeConsumingServiceIndex"] = "2",
            ["Spid:CallbackPath"] = "/cb",
            ["Spid:RemoteSignOutPath"] = "/so",
            ["Spid:SignOutScheme"] = "Cookies",
            ["Spid:UseTokenLifetime"] = "true",
            ["Spid:SkipUnrecognizedRequests"] = "false",
            ["Spid:CacheIdpMetadata"] = "false",
            ["Spid:IdpMetadataCacheDurationInMinutes"] = "5",
            ["Spid:IdpMetadataCacheFilePath"] = "/data/idps.json",
            ["Spid:ClockSkewToleranceInSeconds"] = "30",
            ["Spid:RandomIdentityProvidersOrder"] = "true",
            ["Spid:SecurityLevel"] = "3",
            ["Spid:RequestMethod"] = "Redirect",
            ["Spid:DefaultLanguage"] = "en",
            ["Spid:IdPRegistryURL"] = "https://registry.test/",
            ["Spid:SignatureValidation:EnforceSignatureReferenceBinding"] = "false",
            ["Spid:SignatureValidation:AllowedSignatureAlgorithms:0"] = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            ["Spid:SignatureValidation:AllowedDigestAlgorithms:0"] = "http://www.w3.org/2001/04/xmlenc#sha512",
        }));

        Assert.Equal("https://sp.test/", options.EntityId);
        Assert.True(options.IsStagingValidatorEnabled);
        Assert.True(options.IsLocalValidatorEnabled);
        Assert.True(options.AllowUnsolicitedLogins);
        Assert.Equal("https://sp.test/signin-spid", options.AssertionConsumerServiceURL);
        Assert.Equal((ushort)3, options.AssertionConsumerServiceIndex);
        Assert.Equal((ushort)2, options.AttributeConsumingServiceIndex);
        Assert.Equal("/cb", options.CallbackPath.Value);
        Assert.Equal("/so", options.RemoteSignOutPath.Value);
        Assert.Equal("Cookies", options.SignOutScheme);
        Assert.True(options.UseTokenLifetime);
        Assert.False(options.SkipUnrecognizedRequests);
        Assert.False(options.CacheIdpMetadata);
        Assert.Equal(5, options.IdpMetadataCacheDurationInMinutes);
        Assert.Equal("/data/idps.json", options.IdpMetadataCacheFilePath);
        Assert.Equal(30, options.ClockSkewToleranceInSeconds);
        Assert.True(options.RandomIdentityProvidersOrder);
        Assert.Equal(3, options.SecurityLevel);
        Assert.Equal(RequestMethod.Redirect, options.RequestMethod);
        Assert.Equal("en", options.DefaultLanguage);
        Assert.Equal("https://registry.test/", options.IdPRegistryURL);
        Assert.False(options.SignatureValidation.EnforceSignatureReferenceBinding);
        Assert.Equal(["http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"], options.SignatureValidation.AllowedSignatureAlgorithms);
        Assert.Equal(["http://www.w3.org/2001/04/xmlenc#sha512"], options.SignatureValidation.AllowedDigestAlgorithms);
    }

    [Fact]
    public void Unknown_request_method_falls_back_to_post()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new() { ["Spid:RequestMethod"] = "Carrier pigeon" }));

        Assert.Equal(RequestMethod.Post, options.RequestMethod);
    }

    [Fact]
    public void Providers_and_eidas_are_read()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:AttributeConsumingServiceIndex"] = "4",
            ["Spid:Providers:0:EntityId"] = "https://idp.test/",
            ["Spid:Providers:0:Name"] = "TestIdp",
            ["Spid:Providers:0:Type"] = "StagingProvider",
            ["Spid:Providers:0:OrganizationName"] = "Idp",
            ["Spid:Providers:0:OrganizationDisplayName"] = "Idp display",
            ["Spid:Providers:0:OrganizationLogoUrl"] = "https://idp.test/logo.png",
            ["Spid:Providers:0:SingleSignOnServiceUrlPost"] = "https://idp.test/sso",
            ["Spid:Providers:0:SingleSignOutServiceUrlPost"] = "https://idp.test/slo",
            ["Spid:Providers:0:SingleSignOnServiceUrlRedirect"] = "https://idp.test/sso-r",
            ["Spid:Providers:0:SingleSignOutServiceUrlRedirect"] = "https://idp.test/slo-r",
            ["Spid:Providers:0:SubjectNameIdRemoveText"] = "X-",
            ["Spid:Providers:0:X509SigningCertificate"] = "MIIB",
            ["Spid:Providers:1:Name"] = "Other",
            ["Spid:Providers:1:AttributeConsumingServiceIndex"] = "7",
            ["Eidas:EntityId"] = "https://eidas.test/",
            ["Eidas:Name"] = "Eidas",
            ["Eidas:SingleSignOnServiceUrlPost"] = "https://eidas.test/sso",
            ["Eidas:X509SigningCertificate"] = "MIIC",
        }));

        var providers = options.IdentityProviders.ToList();
        Assert.Equal(3, providers.Count);
        Assert.Equal("https://idp.test/", providers[0].EntityId);
        Assert.Equal(ProviderType.StagingProvider, providers[0].ProviderType);
        Assert.Equal("X-", providers[0].SubjectNameIdRemoveText);
        Assert.Equal((ushort)4, providers[0].AttributeConsumingServiceIndex);
        Assert.Equal(["MIIB"], providers[0].X509SigningCertificates);
        Assert.Equal((ushort)7, providers[1].AttributeConsumingServiceIndex);
        Assert.Equal(ProviderType.StandaloneProvider, providers[2].ProviderType);
        Assert.Equal("https://eidas.test/sso", providers[2].SingleSignOnServiceUrlPost);
    }

    [Fact]
    public void Certificate_is_loaded_from_a_file()
    {
        var path = Path.Combine(directory, "sp.pfx");
        File.WriteAllBytes(path, Pfx("secret"));

        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:Certificate:Source"] = "File",
            ["Spid:Certificate:File:Path"] = path,
            ["Spid:Certificate:File:Password"] = "secret",
        }));

        Assert.Equal(TestPki.Sp.Thumbprint, options.Certificate.Thumbprint);
        Assert.True(options.Certificate.HasPrivateKey);
    }

    [Fact]
    public void Certificate_is_loaded_from_a_raw_string()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:Certificate:Source"] = "Raw",
            ["Spid:Certificate:Raw:Certificate"] = Convert.ToBase64String(Pfx("secret")),
            ["Spid:Certificate:Raw:Password"] = "secret",
        }));

        Assert.Equal(TestPki.Sp.Thumbprint, options.Certificate.Thumbprint);
    }

    [Fact]
    public void Certificate_missing_from_the_store_is_reported()
    {
        var exception = Assert.Throws<SpidException>(() => OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:Certificate:Source"] = "Store",
            ["Spid:Certificate:Store:Location"] = "CurrentUser",
            ["Spid:Certificate:Store:Name"] = "My",
            ["Spid:Certificate:Store:FindType"] = "FindByThumbprint",
            ["Spid:Certificate:Store:FindValue"] = "0000000000000000000000000000000000000000",
            ["Spid:Certificate:Store:validOnly"] = "false",
        })));

        Assert.Equal(SpidErrorCode.CertificateNull, exception.ErrorCode);
    }

    [Fact]
    public void Certificate_without_password_is_rejected()
    {
        var exception = Assert.Throws<SpidException>(() => OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Spid:Certificate:Source"] = "File",
            ["Spid:Certificate:File:Path"] = "sp.pfx",
        })));

        Assert.Equal(SpidErrorCode.CertificatePasswordNullOrEmpty, exception.ErrorCode);
    }

    [Fact]
    public void Options_are_configured_from_the_configuration()
    {
        var options = new SpidOptions();

        options.LoadFromConfiguration(Build(new()
        {
            ["Spid:EntityId"] = "https://sp.test/",
            ["Spid:CallbackPath"] = "/cb",
            ["Spid:DefaultLanguage"] = "en",
            ["Spid:Providers:0:Name"] = "TestIdp",
        }));

        Assert.Equal("https://sp.test/", options.EntityId);
        Assert.Equal("/cb", options.CallbackPath.Value);
        Assert.Equal("en", options.DefaultLanguage);
        // the paths that are not configured keep the default
        Assert.Equal("/signout-spid", options.RemoteSignOutPath.Value);
        Assert.Equal("https://registry.spid.gov.it/entities-idp?&output=json", options.IdPRegistryURL);
    }

    [Fact]
    public void Static_loader_copies_the_configuration_to_the_given_options()
    {
        var target = OptionsHelper.CreateFromConfiguration(Build([]));

        OptionsHelper.LoadFromConfiguration(target, Build(new()
        {
            ["Spid:EntityId"] = "https://sp.test/",
            ["Spid:Providers:0:Name"] = "TestIdp",
        }));

        Assert.Equal("https://sp.test/", target.EntityId);
        Assert.Single(target.IdentityProviders);
    }
}
