using System.Security.Cryptography.X509Certificates;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Conformance;

/// <summary>What a test case needs to build the response: the values, the template blocks, the signers.</summary>
internal sealed class CaseSetup
{
    public ResponseValues Values { get; init; }
    public Dictionary<string, string> Blocks { get; init; }
    public X509Certificate2 ResponseSigner { get; set; }
    public X509Certificate2 AssertionSigner { get; set; }

    /// <summary>Manipulates the signed message (wrapping attacks).</summary>
    public Func<string, string> AfterSigning { get; set; }
}

/// <summary>
/// A response test of the service provider. The catalog replicates the response tests of the SPID validation tool
/// (spid-sp-test, "--response" mode): the numbers are the ones of the AgID test plan.
/// </summary>
internal sealed class ResponseCase
{
    public string Id { get; init; }
    public string Description { get; init; }

    /// <summary>True: the service provider has to accept the response; false: it has to reject it; null: both are fine.</summary>
    public bool? Accepted { get; init; }

    /// <summary>
    /// True when the response is rejected because of its signature (unsigned, wrong key, wrapping attacks, missing ID to reference).
    /// For the other cases the signature is valid, so the rejection has to depend on the content of the response.
    /// </summary>
    public bool SignatureRelated => Id is "02" or "03" or "04" or "05" or "08" or "09" or "33" or "34" or "100" or "xslt" || Id.StartsWith("xsw");

    public Action<CaseSetup> Configure { get; init; } = _ => { };

    public override string ToString() => $"{Id}. {Description}";
}

internal static class ResponseCases
{
    private const string E = SamlResponseBuilder.EntityFormat;

    private static string At(string name, string value) => value is null ? string.Empty : $" {name}=\"{value}\"";

    private static string SubjectConfirmation(string method, string inResponseTo, string notOnOrAfter, string recipient, bool withData = true)
        => $"<saml:SubjectConfirmation{At("Method", method)}>"
           + (withData ? $"<saml:SubjectConfirmationData{At("InResponseTo", inResponseTo)}{At("NotOnOrAfter", notOnOrAfter)}{At("Recipient", recipient)} />" : string.Empty)
           + "</saml:SubjectConfirmation>";

    private static string Conditions(string notBefore, string notOnOrAfter)
        => $"<saml:Conditions{At("NotBefore", notBefore)}{At("NotOnOrAfter", notOnOrAfter)}>{{AudienceRestriction}}</saml:Conditions>";

    private const string Bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    private const string Transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

    private static ResponseCase Ok(string id, string description, Action<CaseSetup> configure = null)
        => new() { Id = id, Description = description, Accepted = true, Configure = configure ?? (_ => { }) };

    private static ResponseCase Ko(string id, string description, Action<CaseSetup> configure = null)
        => new() { Id = id, Description = description, Accepted = false, Configure = configure ?? (_ => { }) };

    private static ResponseCase Ko(int id, string description, Action<CaseSetup> configure)
        => Ko(id.ToString("00"), description, configure);

    public static IReadOnlyList<ResponseCase> All { get; } = Build();

    private static List<ResponseCase> Build()
    {
        var cases = new List<ResponseCase>
        {
            Ok("01", "Response corretta"),

            // ---- signatures
            Ko(2, "Response non firmata", s => { s.ResponseSigner = null; s.AssertionSigner = null; }),
            Ko(3, "Response firmata, Assertion non firmata", s => s.AssertionSigner = null),
            Ko(4, "Response firmata con certificato diverso da quello registrato", s => { s.ResponseSigner = TestPki.Attacker; s.AssertionSigner = TestPki.Attacker; }),
            Ko(5, "Response firmata con certificato diverso, con x509 alternativo presente nella Response", s => { s.ResponseSigner = TestPki.Attacker; s.AssertionSigner = TestPki.Attacker; }),
            Ko("xsw1", "XSW1 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw1),
            Ko("xsw2", "XSW2 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw2),
            Ko("xsw3", "XSW3 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw3),
            Ko("xsw4", "XSW4 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw4),
            Ko("xsw5", "XSW5 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw5),
            Ko("xsw6", "XSW6 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw6),
            Ko("xsw7", "XSW7 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw7),
            Ko("xsw8", "XSW8 Wrapping attack", s => s.AfterSigning = ResponseWrappers.Xsw8),
            Ko("xslt", "XSLT attack", s => s.AfterSigning = ResponseWrappers.Xslt),
            Ko("xxe", "XXE attack (DOCTYPE con entita' esterna)", s => s.Blocks["pre"] = "<?xml version=\"1.0\"?><!DOCTYPE foo [ <!ENTITY % xxe SYSTEM \"http://example.org/#!/auth\"> %xxe; ]>"),

            // ---- Response attributes
            Ko(8, "Response - ID non specificato", s => s.Blocks["ResponseID"] = "ID=\"\""),
            Ko(9, "Response - ID mancante", s => s.Blocks["ResponseID"] = string.Empty),
            Ko(10, "Response - Version diverso da 2.0", s => s.Blocks["Version"] = "Version=\"1.0\""),
            Ko(11, "Response - IssueInstant non specificato", s => s.Blocks["IssueInstant"] = "IssueInstant=\"\""),
            Ko(12, "Response - IssueInstant mancante", s => s.Blocks["IssueInstant"] = string.Empty),
            Ko(13, "Response - Formato IssueInstant non corretto", s => s.Blocks["IssueInstant"] = "IssueInstant=\"2018-09-04\""),
            Ko(14, "Response - IssueInstant precedente alla Request", s => RebuildWithIssueInstant(s, "2018-01-01T00:00:00Z")),
            Ko(15, "Response - IssueInstant successivo alla Request", s => RebuildWithIssueInstant(s, "2099-01-01T00:00:00Z")),
            Ko(16, "Response - InResponseTo non specificato", s =>
            {
                s.Blocks["InResponseTo"] = "InResponseTo=\"\"";
                s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, string.Empty, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl);
            }),
            Ko(17, "Response - InResponseTo mancante", s =>
            {
                s.Blocks["InResponseTo"] = string.Empty;
                s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, null, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl);
            }),
            Ko(18, "Response - InResponseTo diverso dall'ID della Request", s => RebuildWithRequestId(s, "inresponsetodiversodaidrequest")),
            Ko(19, "Response - Destination non specificato", s => s.Blocks["Destination"] = "Destination=\"\""),
            Ko(20, "Response - Destination mancante", s => s.Blocks["Destination"] = string.Empty),
            Ko(21, "Response - Destination diverso da AssertionConsumerServiceURL", s => s.Blocks["Destination"] = "Destination=\"diversodaassertionconsumerserviceurl\""),
            Ko(22, "Response - Elemento Status non specificato", s => s.Blocks["Status"] = "<samlp:Status></samlp:Status>"),
            Ko(23, "Response - Elemento Status mancante", s => s.Blocks["Status"] = string.Empty),
            Ko(24, "Response - Elemento StatusCode non specificato", s => s.Blocks["Status"] = "<samlp:Status><samlp:StatusCode Value=\"\"/></samlp:Status>"),
            Ko(26, "Response - Elemento StatusCode diverso da Success (non valido)", s => s.Blocks["Status"] = "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:statuscodenonvalido\"/></samlp:Status>"),
            Ko(27, "Response - Elemento Issuer non specificato", s => s.Blocks["Issuer"] = $"<saml:Issuer Format=\"{E}\"></saml:Issuer>"),
            Ko(28, "Response - Elemento Issuer mancante", s => s.Blocks["Issuer"] = string.Empty),
            Ko(29, "Response - Elemento Issuer diverso da EntityID IdP", s => s.Blocks["Issuer"] = $"<saml:Issuer Format=\"{E}\">diversodaentityididp</saml:Issuer>"),
            Ko(30, "Response - Attributo Format di Issuer diverso", s => s.Blocks["Issuer"] = $"<saml:Issuer Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:diversodaentity\">{s.Values.Issuer}</saml:Issuer>"),
            Ok("31", "Response - Attributo Format di Issuer omesso", s => s.Blocks["Issuer"] = $"<saml:Issuer>{s.Values.Issuer}</saml:Issuer>"),
            Ko(32, "Response - Elemento Assertion mancante", s => s.Blocks["Assertion"] = string.Empty),

            // ---- Assertion attributes
            Ko(33, "Assertion - ID non specificato", s => s.Blocks["AssertionTag"] = AssertionTag("ID=\"\"", s)),
            Ko(34, "Assertion - ID mancante", s => s.Blocks["AssertionTag"] = AssertionTag(string.Empty, s)),
            Ko(35, "Assertion - Version diverso da 2.0", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, version: "1.0")),
            Ko(36, "Assertion - IssueInstant non specificato", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, issueInstant: "IssueInstant=\"\"")),
            Ko(37, "Assertion - IssueInstant mancante", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, issueInstant: string.Empty)),
            Ko(38, "Assertion - IssueInstant avente formato non corretto", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, issueInstant: "IssueInstant=\"2018-09-06 16:00\"")),
            Ko(39, "Assertion - IssueInstant precedente a IssueInstant della Request", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, issueInstant: "IssueInstant=\"2000-01-01T12:00:00Z\"")),
            Ko(40, "Assertion - IssueInstant successivo a IssueInstant della Request", s => s.Blocks["AssertionTag"] = AssertionTag($"ID=\"{s.Values.AssertionId}\"", s, issueInstant: "IssueInstant=\"2099-01-01T00:00:00Z\"")),

            // ---- Subject
            Ko(41, "Assertion - Elemento Subject non specificato", s => s.Blocks["SubjectTag"] = "<saml:Subject></saml:Subject>"),
            Ko(42, "Assertion - Elemento Subject mancante", s => s.Blocks["SubjectTag"] = string.Empty),
            Ko(43, "Assertion - Elemento NameID non specificato", s => s.Blocks["SubjectNameID"] = $"<saml:NameID Format=\"{Transient}\" NameQualifier=\"\"></saml:NameID>"),
            Ko(44, "Assertion - Elemento NameID mancante", s => s.Blocks["SubjectNameID"] = string.Empty),
            Ko(45, "Assertion - Attributo Format di NameID non specificato", s => s.Blocks["SubjectNameID"] = $"<saml:NameID Format=\"\" NameQualifier=\"{s.Values.NameIdNameQualifier}\">{s.Values.NameId}</saml:NameID>"),
            Ko(46, "Assertion - Attributo Format di NameID mancante", s => s.Blocks["SubjectNameID"] = $"<saml:NameID NameQualifier=\"{s.Values.NameIdNameQualifier}\">{s.Values.NameId}</saml:NameID>"),
            Ko(47, "Assertion - Attributo Format di NameID diverso", s => s.Blocks["SubjectNameID"] = $"<saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:diversodatransient\" NameQualifier=\"{s.Values.NameIdNameQualifier}\">{s.Values.NameId}</saml:NameID>"),
            Ko(48, "Assertion - Attributo NameQualifier di NameID non specificato", s => s.Blocks["SubjectNameID"] = $"<saml:NameID Format=\"{Transient}\" NameQualifier=\"\">{s.Values.NameId}</saml:NameID>"),
            Ko(49, "Assertion - Attributo NameQualifier di NameID mancante", s => s.Blocks["SubjectNameID"] = $"<saml:NameID Format=\"{Transient}\">{s.Values.NameId}</saml:NameID>"),
            Ko(51, "Assertion - Elemento SubjectConfirmation non specificato", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, null, null, null, withData: false)),
            Ko(52, "Assertion - Elemento SubjectConfirmation mancante", s => s.Blocks["SubjectConfirmation"] = string.Empty),
            Ko(53, "Assertion - Attributo Method di SubjectConfirmation non specificato", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(string.Empty, s.Values.AuthnRequestId, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(54, "Assertion - Attributo Method di SubjectConfirmation mancante", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(null, s.Values.AuthnRequestId, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(55, "Assertion - Attributo Method di SubjectConfirmation diverso", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation("urn:oasis:names:tc:SAML:2.0:cm:diversodabearer", s.Values.AuthnRequestId, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(56, "Assertion - Elemento SubjectConfirmationData mancante", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, null, null, null, withData: false)),
            Ko(57, "Assertion - Recipient di SubjectConfirmationData non specificato", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, s.Values.NotOnOrAfter, string.Empty)),
            Ko(58, "Assertion - Recipient di SubjectConfirmationData mancante", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, s.Values.NotOnOrAfter, null)),
            Ko(59, "Assertion - Recipient di SubjectConfirmationData diverso da AssertionConsumerServiceURL", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, s.Values.NotOnOrAfter, "diversodaassertionconsumerserviceurl")),
            Ko(60, "Assertion - InResponseTo di SubjectConfirmationData non specificato", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, string.Empty, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(61, "Assertion - InResponseTo di SubjectConfirmationData mancante", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, null, s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(62, "Assertion - InResponseTo di SubjectConfirmationData diverso dall'ID della Request", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, "diversodaauthnrequestid", s.Values.NotOnOrAfter, s.Values.AssertionConsumerUrl)),
            Ko(63, "Assertion - NotOnOrAfter di SubjectConfirmationData non specificato", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, string.Empty, s.Values.AssertionConsumerUrl)),
            Ko(64, "Assertion - NotOnOrAfter di SubjectConfirmationData mancante", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, null, s.Values.AssertionConsumerUrl)),
            Ko(65, "Assertion - NotOnOrAfter di SubjectConfirmationData avente formato non corretto", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, "2018.09.18", s.Values.AssertionConsumerUrl)),
            Ko(66, "Assertion - NotOnOrAfter di SubjectConfirmationData precedente all'istante di ricezione", s => s.Blocks["SubjectConfirmation"] = SubjectConfirmation(Bearer, s.Values.AuthnRequestId, "2000-01-01T00:00:00Z", s.Values.AssertionConsumerUrl)),

            // ---- Assertion Issuer
            Ko(68, "Assertion - Elemento Issuer mancante", s => s.Blocks["AssertionIssuer"] = string.Empty),
            Ko(69, "Assertion - Elemento Issuer diverso da EntityID IdP", s => s.Blocks["AssertionIssuer"] = $"<saml:Issuer Format=\"{E}\">diversodaentityididp</saml:Issuer>"),
            Ko(70, "Assertion - Attributo Format di Issuer non specificato", s => s.Blocks["AssertionIssuer"] = $"<saml:Issuer Format=\"\">{s.Values.Issuer}</saml:Issuer>"),
            Ko(71, "Assertion - Attributo Format di Issuer mancante", s => s.Blocks["AssertionIssuer"] = $"<saml:Issuer>{s.Values.Issuer}</saml:Issuer>"),
            Ko(72, "Assertion - Attributo Format di Issuer diverso", s => s.Blocks["AssertionIssuer"] = $"<saml:Issuer Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:diversodaentity\">{s.Values.Issuer}</saml:Issuer>"),

            // ---- Conditions
            Ko(73, "Assertion - Elemento Conditions non specificato", s => s.Blocks["AudienceRestriction"] = string.Empty),
            Ko(74, "Assertion - Elemento Conditions mancante", s => s.Blocks["Conditions"] = string.Empty),
            Ko(75, "Assertion - NotBefore di Conditions non specificato", s => s.Blocks["Conditions"] = Conditions(string.Empty, s.Values.NotOnOrAfter)),
            Ko(76, "Assertion - NotBefore di Conditions mancante", s => s.Blocks["Conditions"] = Conditions(null, s.Values.NotOnOrAfter)),
            Ko(77, "Assertion - NotBefore di Conditions avente formato non corretto", s => s.Blocks["Conditions"] = Conditions("2018/09/10", s.Values.NotOnOrAfter)),
            Ko(78, "Assertion - NotBefore di Conditions successivo all'istante di ricezione", s => s.Blocks["Conditions"] = Conditions("2099-01-01T00:00:00Z", s.Values.NotOnOrAfter)),
            Ko(79, "Assertion - NotOnOrAfter di Conditions non specificato", s => s.Blocks["Conditions"] = Conditions("2099-01-01T00:00:00Z", string.Empty)),
            Ko(80, "Assertion - NotOnOrAfter di Conditions mancante", s => s.Blocks["Conditions"] = Conditions("2099-01-01T00:00:00Z", null)),
            Ko(81, "Assertion - NotOnOrAfter di Conditions avente formato non corretto", s => s.Blocks["Conditions"] = Conditions("2099-01-01T00:00:00Z", "10-09-2018")),
            Ko(82, "Assertion - NotOnOrAfter di Conditions precedente all'istante di ricezione", s => s.Blocks["Conditions"] = Conditions("2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z")),
            Ko(83, "Assertion - Elemento AudienceRestriction non specificato", s => s.Blocks["AudienceRestriction"] = "<saml:AudienceRestriction></saml:AudienceRestriction>"),
            Ko(84, "Assertion - Elemento AudienceRestriction mancante", s => s.Blocks["AudienceRestriction"] = string.Empty),
            Ko(85, "Assertion - Elemento Audience non specificato", s => s.Blocks["AudienceRestriction"] = "<saml:AudienceRestriction><saml:Audience></saml:Audience></saml:AudienceRestriction>"),
            Ko(86, "Assertion - Elemento Audience mancante", s => s.Blocks["AudienceRestriction"] = "<saml:AudienceRestriction></saml:AudienceRestriction>"),
            Ko(87, "Assertion - Elemento Audience diverso da EntityID del Service Provider", s => s.Blocks["AudienceRestriction"] = "<saml:AudienceRestriction><saml:Audience>diversodaentityidsp</saml:Audience></saml:AudienceRestriction>"),

            // ---- AuthnStatement
            Ko(88, "Assertion - Elemento AuthnStatement non specificato", s => s.Blocks["AuthnContext"] = string.Empty),
            Ko(89, "Assertion - Elemento AuthnStatement mancante", s => s.Blocks["AuthnStatement"] = string.Empty),
            Ko(90, "Assertion - Elemento AuthnContext non specificato", s => s.Blocks["AuthnContext"] = "<saml:AuthnContext></saml:AuthnContext>"),
            Ko(91, "Assertion - Elemento AuthnContext mancante", s => s.Blocks["AuthnContext"] = string.Empty),
            Ko(92, "Assertion - Elemento AuthnContextClassRef non specificato", s => s.Blocks["AuthnContext"] = "<saml:AuthnContext><saml:AuthnContextClassRef></saml:AuthnContextClassRef></saml:AuthnContext>"),
            Ko(93, "Assertion - Elemento AuthnContextClassRef mancante", s => s.Blocks["AuthnContext"] = "<saml:AuthnContext></saml:AuthnContext>"),
            Ko(94, "Assertion - AuthnContextClassRef SpidL1 con livello richiesto 2 (Comparison minimum)", s => s.Values.AuthnContextClassRef = "https://www.spid.gov.it/SpidL1"),
            Ok("95", "Assertion - AuthnContextClassRef SpidL2 con livello richiesto 2 (Comparison minimum)", s => s.Values.AuthnContextClassRef = "https://www.spid.gov.it/SpidL2"),
            Ok("96", "Assertion - AuthnContextClassRef SpidL3 con livello richiesto 2 (Comparison minimum)", s => s.Values.AuthnContextClassRef = "https://www.spid.gov.it/SpidL3"),
            Ko(97, "Assertion - AuthnContextClassRef impostato ad un valore non previsto", s => s.Values.AuthnContextClassRef = "urn:oasis:names:tc:SAML:2.0:ac:classes:SpidL1"),

            // ---- AttributeStatement
            Ko(98, "Assertion - AttributeStatement presente senza Attribute", s => s.Blocks["AttributeStatement"] = "<saml:AttributeStatement></saml:AttributeStatement>"),
            Ko(99, "Assertion - AttributeStatement presente con Attribute non specificato", s => s.Blocks["AttributeStatement"] = "<saml:AttributeStatement><saml:Attribute Name=\"spidCode\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\"></saml:Attribute></saml:AttributeStatement>"),
            Ko(100, "Assertion - Firma dell'Assertion con certificato diverso da quello della Response", s => s.AssertionSigner = TestPki.Attacker),
            new() { Id = "103", Description = "Assertion - Set di attributi inviato diverso da quello richiesto", Accepted = null, Configure = s => s.Values.Attributes = new() { ["spidCode"] = "AGID-001", ["address"] = "via Test" } },

            // ---- Anomalie utente
            Ko(104, "Anomalie utente - Ripetuta sottomissione di credenziali errate (Anomalia 19)", s => Anomaly(s, 19)),
            Ko(105, "Anomalie utente - Utente privo di credenziali compatibili (Anomalia 20)", s => Anomaly(s, 20)),
            Ko(106, "Anomalie utente - Timeout (Anomalia 21)", s => Anomaly(s, 21)),
            Ko(107, "Anomalie utente - Consenso negato (Anomalia 22)", s => Anomaly(s, 22)),
            Ko(108, "Anomalie utente - Credenziali bloccate (Anomalia 23)", s => Anomaly(s, 23)),
            Ko(111, "Anomalie utente - Processo di autenticazione annullato dall'utente (Anomalia 25)", s => Anomaly(s, 25)),

            // ---- Accepted variants
            Ok("109", "Attributi senza NameFormat, con dichiarazione XML", s =>
            {
                s.Values.AttributesNameFormat = false;
                s.Blocks["pre"] = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?> ";
            }),
            Ok("110", "Response - IssueInstant con millisecondi", s => s.Blocks["IssueInstant"] = MillisecondsIssueInstant()),
        };

        return cases;
    }

    private static string MillisecondsIssueInstant()
        => "IssueInstant=\"" + DateTime.UtcNow.AddSeconds(-1).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture) + "\"";

    private static string AssertionTag(string id, CaseSetup s, string version = "2.0", string issueInstant = null)
        => $"<saml:Assertion {id} {issueInstant ?? $"IssueInstant=\"{s.Values.IssueInstant}\""} Version=\"{version}\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">";

    /// <summary>The identity provider answers with an error status (the user could not be authenticated).</summary>
    private static void Anomaly(CaseSetup s, int number)
    {
        var v = s.Values;
        s.Blocks["Status"] = "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\">"
            + "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:AuthnFailed\" /></samlp:StatusCode>"
            + $"<samlp:StatusMessage>ErrorCode nr{number}</samlp:StatusMessage></samlp:Status>";
        s.Blocks["Assertion"] = string.Empty;
        s.Blocks["response_signature"] = string.Empty;
        s.ResponseSigner = null;
        s.AssertionSigner = null;
        _ = v;
    }

    // the IssueInstant / request id are part of several blocks: the blocks are built again with the new value
    private static void RebuildWithIssueInstant(CaseSetup s, string issueInstant)
    {
        s.Values.IssueInstant = issueInstant;
        foreach (var pair in SamlResponseBuilder.DefaultBlocks(s.Values).Where(p => p.Key is "IssueInstant" or "AssertionTag" or "Conditions"))
        {
            s.Blocks[pair.Key] = pair.Value;
        }
    }

    private static void RebuildWithRequestId(CaseSetup s, string requestId)
    {
        s.Values.AuthnRequestId = requestId;
        foreach (var pair in SamlResponseBuilder.DefaultBlocks(s.Values).Where(p => p.Key is "InResponseTo" or "SubjectConfirmation"))
        {
            s.Blocks[pair.Key] = pair.Value;
        }
    }
}
