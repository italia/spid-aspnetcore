using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Models.ServiceProviders;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>The service providers of the SPID profiles, configured as the technical rules require.</summary>
internal static class MetadataFixtures
{
    public const string EntityId = "https://sp.test/";

    private static void Common(ServiceProvider provider, string entityId)
    {
        provider.Id = Guid.NewGuid();
        provider.Certificate = TestPki.Sp;
        provider.SingleLogoutServiceLocations =
        [
            new SingleLogoutService { ProtocolBinding = ProtocolBinding.POST, Location = entityId.TrimEnd('/') + "/signout-spid" },
            new SingleLogoutService { ProtocolBinding = ProtocolBinding.Redirect, Location = entityId.TrimEnd('/') + "/signout-spid-redirect" },
        ];
        provider.AssertionConsumerServices =
        [
            new AssertionConsumerService { ProtocolBinding = ProtocolBinding.POST, Location = entityId.TrimEnd('/') + "/signin-spid", Index = 0, IsDefault = true },
            new AssertionConsumerService { ProtocolBinding = ProtocolBinding.POST, Location = entityId.TrimEnd('/') + "/signin-spid-1", Index = 1, IsDefault = false },
        ];
        provider.AttributeConsumingServices =
        [
            new AttributeConsumingService
            {
                Index = 0,
                ServiceName = "Servizio di test",
                ServiceDescription = "Servizio di test",
                ClaimTypes = [SpidClaimTypes.Name, SpidClaimTypes.FamilyName, SpidClaimTypes.FiscalNumber, SpidClaimTypes.Email],
            },
            new AttributeConsumingService
            {
                Index = 1,
                ServiceName = "Servizio completo",
                ServiceDescription = "Servizio completo",
                ClaimTypes = [SpidClaimTypes.SpidCode, SpidClaimTypes.DateOfBirth, SpidClaimTypes.MobilePhone],
            },
        ];
    }

    public static ServiceProviderPublic Public()
    {
        var provider = new ServiceProviderPublic
        {
            EntityId = EntityId,
            OrganizationName = "Comune di Test",
            OrganizationDisplayName = "Comune di Test",
            OrganizationURL = "https://www.comunedit.est/",
            IPACode = "c_h501",
            VatNumber = "IT01234567890",
            FiscalCode = "01234567890",
            EmailAddress = "protocollo@comunedit.est",
            TelephoneNumber = "+390123456789",
        };
        Common(provider, EntityId);
        return provider;
    }

    public static ServiceProviderPrivate Private()
    {
        var provider = new ServiceProviderPrivate
        {
            EntityId = EntityId,
            OrganizationName = "Azienda Test S.p.A.",
            OrganizationDisplayName = "Azienda Test",
            OrganizationURL = "https://www.aziendatest.it/",
            VatNumber = "IT01234567890",
            FiscalCode = "01234567890",
            Company = "Azienda Test S.p.A.",
            EmailAddress = "info@aziendatest.it",
            TelephoneNumber = "+390123456789",
            BillingCompany = "Azienda Test S.p.A.",
            BillingEmailAddress = "fatture@aziendatest.it",
            BillingTelephoneNumber = "+390123456789",
            CessionarioCommittenteIdPaese = "IT",
            CessionarioCommittenteIdCodice = "01234567890",
            CessionarioCommittenteCodiceFiscale = "01234567890",
            CessionarioCommittenteDenominazione = "Azienda Test S.p.A.",
            CessionarioCommittenteIndirizzo = "Via Roma",
            CessionarioCommittenteNumeroCivico = "1",
            CessionarioCommittenteCAP = "00100",
            CessionarioCommittenteComune = "Roma",
            CessionarioCommittenteProvincia = "RM",
            CessionarioCommittenteNazione = "IT",
        };
        Common(provider, EntityId);
        return provider;
    }

    private static string AggregatorId(string activity) => $"https://aggregator.test/{activity}/";

    public static T PublicAggregator<T>(string activity) where T : ServiceProviderPublicAggregator, new()
    {
        var provider = new T
        {
            AggregatorEntityId = AggregatorId(activity),
            AggregatedEntityId = EntityId,
            OrganizationName = "Aggregatore Test S.r.l.",
            OrganizationDisplayName = "Aggregatore Test",
            OrganizationURL = "https://www.aggregatore.test/",
            AggregatorIPACode = "c_h501",
            AggregatorVatNumber = "IT01234567890",
            AggregatorFiscalCode = "01234567890",
            AggregatorCompany = "Aggregatore Test S.r.l.",
            AggregatorEmailAddress = "info@aggregatore.test",
            AggregatorTelephoneNumber = "+390123456789",
            AggregatedIPACode = "c_a001",
            AggregatedVatNumber = "IT09876543210",
            AggregatedFiscalCode = "09876543210",
        };
        Common(provider, AggregatorId(activity));
        return provider;
    }

    public static T PrivateAggregator<T>(string activity) where T : ServiceProviderPrivateAggregator, new()
    {
        var provider = new T
        {
            AggregatorEntityId = AggregatorId(activity),
            AggregatedEntityId = EntityId,
            OrganizationName = "Aggregato Test S.r.l.",
            OrganizationDisplayName = "Aggregatore Test",
            OrganizationURL = "https://www.aggregatore.test/",
            AggregatorVatNumber = "IT01234567890",
            AggregatorFiscalCode = "01234567890",
            AggregatorCompany = "Aggregatore Test S.r.l.",
            AggregatorEmailAddress = "info@aggregatore.test",
            AggregatorTelephoneNumber = "+390123456789",
            AggregatedVatNumber = "IT09876543210",
            AggregatedFiscalCode = "09876543210",
            AggregatedCompany = "Aggregato Test S.r.l.",
            BillingCompany = "Aggregatore Test S.r.l.",
            BillingEmailAddress = "fatture@aggregatore.test",
            BillingTelephoneNumber = "+390123456789",
            CessionarioCommittenteIdPaese = "IT",
            CessionarioCommittenteIdCodice = "09876543210",
            CessionarioCommittenteCodiceFiscale = "09876543210",
            CessionarioCommittenteDenominazione = "Aggregato Test S.r.l.",
            CessionarioCommittenteIndirizzo = "Via Roma",
            CessionarioCommittenteNumeroCivico = "1",
            CessionarioCommittenteCAP = "00100",
            CessionarioCommittenteComune = "Roma",
            CessionarioCommittenteProvincia = "RM",
            CessionarioCommittenteNazione = "IT",
        };
        Common(provider, AggregatorId(activity));
        return provider;
    }

    public static ServiceProviderPublicFullOperator PublicFullOperator()
    {
        var provider = new ServiceProviderPublicFullOperator
        {
            AggregatorEntityId = AggregatorId("pub-op-full"),
            AggregatedEntityId = EntityId,
            OrganizationName = "Operatore Test S.r.l.",
            OrganizationDisplayName = "Operatore Test",
            OrganizationURL = "https://www.operatore.test/",
            OperatorVatNumber = "IT01234567890",
            OperatorIPACode = "c_h501",
            OperatorFiscalCode = "01234567890",
            OperatorCompany = "Operatore Test S.r.l.",
            OperatorEmailAddress = "info@operatore.test",
            OperatorTelephoneNumber = "+390123456789",
        };
        Common(provider, AggregatorId("pub-op-full"));
        return provider;
    }

    public static ServiceProviderPublicLightOperator PublicLightOperator()
    {
        var provider = new ServiceProviderPublicLightOperator
        {
            AggregatorEntityId = AggregatorId("pub-op-lite"),
            AggregatedEntityId = EntityId,
            OrganizationName = "Operatore Test S.r.l.",
            OrganizationDisplayName = "Operatore Test",
            OrganizationURL = "https://www.operatore.test/",
            OperatorVatNumber = "IT01234567890",
            OperatorIPACode = "c_h501",
            OperatorFiscalCode = "01234567890",
            OperatorCompany = "Operatore Test S.r.l.",
            OperatorEmailAddress = "info@operatore.test",
            OperatorTelephoneNumber = "+390123456789",
            AggregatedIPACode = "c_a001",
            AggregatedVatNumber = "IT09876543210",
            AggregatedFiscalCode = "09876543210",
        };
        Common(provider, AggregatorId("pub-op-lite"));
        return provider;
    }

    public static string XsdDirectory => Path.Combine(AppContext.BaseDirectory, "xsd");
}
