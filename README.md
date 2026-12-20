# AspNetCore Remote Authenticator for SPID
This is a custom implementation of an AspNetCore RemoteAuthenticationHandler for SPID (a.k.a. the Italian 'Sistema Pubblico di Identità Digitale').
Since it's an Italian-only thing, there's no point in struggling with an english README, just italian from now on.

Lo scopo di questo progetto è quello di fornire uno strumento semplice ed immediato per integrare, in una WebApp sviluppata con AspNetCore MVC, i servizi di autenticazione di SPID, automatizzando i flussi di login/logout, la gestione del protocollo SAML, la security e semplificando le attività di sviluppo e markup.
All'interno del repository è presente sia il codice della libreria (SPID.AspNetCore.Authentication), che una web app demo (SPID.AspNetCore.WebApp) che mostra una integrazione di esempio della libreria all'interno di un'app AspNetCore ed è utilizzata anche nell'action di CI per la validazione dei test di compliance.

# Integrazione

**Requisiti**: .NET 8, 9, 10 o 11 (`net8.0`, `net9.0`, `net10.0`, `net11.0`), ASP.NET Core. Per le versioni di .NET non più supportate usare la 3.x (vedi [Upgrade](#upgrade-dalla-versione-3x-alla-4x)).

La libreria viene distribuita sotto forma di pacchetto NuGet, installabile tramite il comando

`dotnet add package SPID.AspNetCore.Authentication`

(oppure, da Package Manager Console, `Install-Package SPID.AspNetCore.Authentication`).

A questo punto è sufficiente, all'interno dello `Startup.cs`, aggiungere le seguenti righe:

```csharp
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews();
    services
        .AddAuthentication(o => {
            o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultChallengeScheme = SpidDefaults.AuthenticationScheme;
        })
        .AddSpid(o => {
            o.LoadFromConfiguration(Configuration);
        })
        .AddCookie();
}

public void Configure(IApplicationBuilder app)
{
    // ...
    app.UseRouting();
    app.UseAuthentication();   // obbligatorio, prima di UseAuthorization
    app.UseAuthorization();

    app.AddSpidSPMetadataEndpoints();   // espone i metadata dei Service Provider (vedi la sezione dedicata)

    app.UseEndpoints(endpoints => endpoints.MapDefaultControllerRoute());
}
```

Con il modello di hosting minimale (`Program.cs`) le stesse chiamate si scrivono su `builder.Services` e su `app`:

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services
    .AddAuthentication(o => {
        o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultChallengeScheme = SpidDefaults.AuthenticationScheme;
    })
    .AddSpid(o => o.LoadFromConfiguration(builder.Configuration))
    .AddCookie();

var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.AddSpidSPMetadataEndpoints();
app.MapDefaultControllerRoute();
app.Run();
```

Se non servono opzioni aggiuntive è disponibile anche l'overload `.AddSpid(Configuration)`, che equivale a `.AddSpid(o => o.LoadFromConfiguration(Configuration))`.

In questo modo vengono aggiunti i middleware necessari per la gestione delle richieste/risposte di login/logout da/verso SPID. Tali middleware aggiungono alla webapp gli endpoint `/signin-spid` e `/signout-spid` sui quali la libreria è in ascolto per interpretare le risposte rispettivamente di Login e Logout provenienti dagli IdentityProvider di spid. Tali endpoint, nella loro URL assoluta, e quindi comprensivi di schema e hostname (ad esempio `https://webapp.customdomain.it/signin-spid` e `https://webapp.customdomain.it/signout-spid`), devono essere indicati rispettivamente nei tag `AssertionConsumerService` e `SingleLogoutService` del metadata del SP.

Nella libreria è inclusa anche l'implementazione di un TagHelper per la renderizzazione (conforme alle specifiche) del pulsante "Entra con SPID".
Per renderizzare il pulsante è sufficiente aggiungere il seguente codice alla View Razor dove lo si desidera posizionare:

```razor
@using SPID.AspNetCore.Authentication
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
@addTagHelper *, SPID.AspNetCore.Authentication
@{
	ViewData["Title"] = "Login Page";
}
@section styles {
	<style spid></style>
}
<div class="text-center">
	<h1 class="display-4">Welcome</h1>
	<spid-providers challenge-url="/home/login" size="Medium" class="text-left"></spid-providers>
</div>

@section scripts {
	<script spid></script>
}
```

Il TagHelper `spid-providers` si occuperà di generare automaticamente il codice HTML necessario per la renderizzazione della lista di IdentityProviders che è stata recuperata in automatico dallo SPID Registry in fase di startup. L'attributo `size` può essere valorizzato con i valori `Small, Medium, Large, ExtraLarge`.
`<style spid></style>` e `<script spid></script>` invece rappresentano i TagHelper per la renderizzazione rispettivamente delle classi CSS e del codice JS necessari all'esecuzione del pulsante.
Un esempio completo di webapp AspNetCore MVC che fa uso di questa libreria è presente all'interno di questo repository sotto la cartella `samples/1_SimpleSPWebApp/SPID.AspNetCore.WebApp`. Per utilizzarla è sufficiente configurare in `appsettings.json` i parametri `AssertionConsumerServiceIndex`, `AttributeConsumingServiceIndex`, `EntityId` e `Certificate` con quelli relativi al proprio metadata di test, e lanciare la webapp.

# Configurazione
E' possibile configurare la libreria leggendo le impostazioni da Configurazione, tramite il comando

```csharp
o.LoadFromConfiguration(Configuration);
```

In particolare è possibile aggiungere alla configurazione una sezione 'Spid' che ha il seguente formato

```json
  "Spid": {
    "Providers": [
      {
        "EntityId": "https://validator.spid.gov.it",
        "Name": "Validator",
        "OrganizationName": "Validator SPID",
        "OrganizationDisplayName": "Validator SPID",
        "X509SigningCertificate": "MIIEATCCAumgAwIBAgIUKnIX6ljIqVPkFQ8hJVj8KAYegBIwDQYJKoZIhvcNAQELBQAwgY8xCzAJBgNVBAYTAklUMQ0wCwYDVQQIDARSb21lMQ0wCwYDVQQHDARSb21lMQ0wCwYDVQQKDARBZ0lEMQ0wCwYDVQQLDARBZ0lEMR4wHAYDVQQDDBV2YWxpZGF0b3Iuc3BpZC5nb3YuaXQxJDAiBgkqhkiG9w0BCQEWFXNwaWQudGVjaEBhZ2lkLmdvdi5pdDAeFw0yMzEwMTgwNjI1MjVaFw0yNTEwMTcwNjI1MjVaMIGPMQswCQYDVQQGEwJJVDENMAsGA1UECAwEUm9tZTENMAsGA1UEBwwEUm9tZTENMAsGA1UECgwEQWdJRDENMAsGA1UECwwEQWdJRDEeMBwGA1UEAwwVdmFsaWRhdG9yLnNwaWQuZ292Lml0MSQwIgYJKoZIhvcNAQkBFhVzcGlkLnRlY2hAYWdpZC5nb3YuaXQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDrvNDIgz4davA/fTJEc10f6yptnLojSspzXgP61EAg4REGmwfhbEP8+2v5pN4mVeCdL3saFUiFbn3LZRDbHAwKkoE6Uzi+mD7cPGqj10jtHU9i82C5cv2hta7VmPZkm0DFWFcayMiqfCqG8u19ntL/PX5bUa3mUcDQ6LNG+0qM9JTeHpB3UjP1Dh881i3zdqbi1mBWtJYPDkdHerZwem0+E8cdv01d3P9593Ui8zQ6jnT3eRDRVH+yquy9sxEUuds4fcF95kJhXK7YOdZQyU2+xg0bLO35XajvCSBGIqVsTBbTd5M154EU/+dfklL9AeXBwF9NoGpa2gc+CJCOfgqvAgMBAAGjUzBRMB0GA1UdDgQWBBTqP5J762zVXV2hiVxZBqw1UGdFKjAfBgNVHSMEGDAWgBTqP5J762zVXV2hiVxZBqw1UGdFKjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQDRlOps/3rEXdEc2SAbFUjU6PmoD+ycpQvMvhn1fbrScLB4v4MnsaT5pCgLsxfglb+cDjgkRyEXhs1K6sTsJhTkJ9t9sYgwLVlxuqxKPPxOab0JUZ5/9UsxZ0eKnw0ZmW2VYFIZ6u3zm8RwWZXtpm97w0p43c31fQ0Dc0+KFTKjgQ5q7oG67fV1M0aQaC9wjnthtjCIkBXyK+T637INAoSN4SXIiaZR7OTSTKzJzSBfg+CHGvUTlYVZe9vUx+0filRd0NAv5eCdGPyVbLieCGxJgNnV970TE0olp2VOmAE6O6kvisIvf2Lf3kNtuDTcov+tnKsS3L1FanDUjjZnkTaO",
        "OrganizationLogoUrl": "https://validator.spid.gov.it/img/idp-logo.png",
        "SingleSignOnServiceUrlPost": "https://validator.spid.gov.it/samlsso",
        "SingleSignOutServiceUrlPost": "https://validator.spid.gov.it/samlsso",
        "SingleSignOnServiceUrlRedirect": "https://validator.spid.gov.it/samlsso",
        "SingleSignOutServiceUrlRedirect": "https://validator.spid.gov.it/samlsso",
        "Type": "StagingProvider"
      },
      {
        "EntityId": "https://localhost:8080",
        "Name": "SpidSpTest",
        "OrganizationName": "SpidSpTest",
        "OrganizationDisplayName": "SpidSpTest",
        "X509SigningCertificate": "MIIEGDCCAwCgAwIBAgIJAOrYj9oLEJCwMA0GCSqGSIb3DQEBCwUAMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdDAeFw0xOTA0MTExMDAyMDhaFw0yNTAzMDgxMDAyMDhaMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK8kJVo+ugRrbbv9xhXCuVrqi4B7/MQzQc62ocwlFFujJNd4m1mXkUHFbgvwhRkQqo2DAmFeHiwCkJT3K1eeXIFhNFFroEzGPzONyekLpjNvmYIs1CFvirGOj0bkEiGaKEs+/umzGjxIhy5JQlqXE96y1+Izp2QhJimDK0/KNij8I1bzxseP0Ygc4SFveKS+7QO+PrLzWklEWGMs4DM5Zc3VRK7g4LWPWZhKdImC1rnS+/lEmHSvHisdVp/DJtbSrZwSYTRvTTz5IZDSq4kAzrDfpj16h7b3t3nFGc8UoY2Ro4tRZ3ahJ2r3b79yK6C5phY7CAANuW3gDdhVjiBNYs0CAwEAAaOByjCBxzAdBgNVHQ4EFgQU3/7kV2tbdFtphbSA4LH7+w8SkcwwgZcGA1UdIwSBjzCBjIAU3/7kV2tbdFtphbSA4LH7+w8SkcyhaaRnMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdIIJAOrYj9oLEJCwMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJNFqXg/V3aimJKUmUaqmQEEoSc3qvXFITvT5f5bKw9yk/NVhR6wndL+z/24h1OdRqs76blgH8k116qWNkkDtt0AlSjQOx5qvFYh1UviOjNdRI4WkYONSw+vuavcx+fB6O5JDHNmMhMySKTnmRqTkyhjrch7zaFIWUSV7hsBuxpqmrWDoLWdXbV3eFH3mINA5AoIY/m0bZtzZ7YNgiFWzxQgekpxd0vcTseMnCcXnsAlctdir0FoCZztxMuZjlBjwLTtM6Ry3/48LMM8Z+lw7NMciKLLTGQyU8XmKKSSOh0dGh5Lrlt5GxIIJkH81C0YimWebz8464QPL3RbLnTKg+c=",
        "OrganizationLogoUrl": "https://validator.spid.gov.it/img/idp-logo.png",
        "SingleSignOnServiceUrlPost": "https://localhost:8080/samlsso",
        "SingleSignOutServiceUrlPost": "https://localhost:8080/samlsso",
        "SingleSignOnServiceUrlRedirect": "https://localhost:8080/samlsso",
        "SingleSignOutServiceUrlRedirect": "https://localhost:8080/samlsso",
        "Type": "DevelopmentProvider"
      },
      {
        "EntityId": "https://demo.spid.gov.it/validator",
        "Name": "DemoSpid",
        "OrganizationName": "DemoSpid",
        "OrganizationDisplayName": "DemoSpid",
        "X509SigningCertificate": "MIIEGDCCAwCgAwIBAgIJAOrYj9oLEJCwMA0GCSqGSIb3DQEBCwUAMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdDAeFw0xOTA0MTExMDAyMDhaFw0yNTAzMDgxMDAyMDhaMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK8kJVo+ugRrbbv9xhXCuVrqi4B7/MQzQc62ocwlFFujJNd4m1mXkUHFbgvwhRkQqo2DAmFeHiwCkJT3K1eeXIFhNFFroEzGPzONyekLpjNvmYIs1CFvirGOj0bkEiGaKEs+/umzGjxIhy5JQlqXE96y1+Izp2QhJimDK0/KNij8I1bzxseP0Ygc4SFveKS+7QO+PrLzWklEWGMs4DM5Zc3VRK7g4LWPWZhKdImC1rnS+/lEmHSvHisdVp/DJtbSrZwSYTRvTTz5IZDSq4kAzrDfpj16h7b3t3nFGc8UoY2Ro4tRZ3ahJ2r3b79yK6C5phY7CAANuW3gDdhVjiBNYs0CAwEAAaOByjCBxzAdBgNVHQ4EFgQU3/7kV2tbdFtphbSA4LH7+w8SkcwwgZcGA1UdIwSBjzCBjIAU3/7kV2tbdFtphbSA4LH7+w8SkcyhaaRnMGUxCzAJBgNVBAYTAklUMQ4wDAYDVQQIEwVJdGFseTENMAsGA1UEBxMEUm9tZTENMAsGA1UEChMEQWdJRDESMBAGA1UECxMJQWdJRCBURVNUMRQwEgYDVQQDEwthZ2lkLmdvdi5pdIIJAOrYj9oLEJCwMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJNFqXg/V3aimJKUmUaqmQEEoSc3qvXFITvT5f5bKw9yk/NVhR6wndL+z/24h1OdRqs76blgH8k116qWNkkDtt0AlSjQOx5qvFYh1UviOjNdRI4WkYONSw+vuavcx+fB6O5JDHNmMhMySKTnmRqTkyhjrch7zaFIWUSV7hsBuxpqmrWDoLWdXbV3eFH3mINA5AoIY/m0bZtzZ7YNgiFWzxQgekpxd0vcTseMnCcXnsAlctdir0FoCZztxMuZjlBjwLTtM6Ry3/48LMM8Z+lw7NMciKLLTGQyU8XmKKSSOh0dGh5Lrlt5GxIIJkH81C0YimWebz8464QPL3RbLnTKg+c=",
        "OrganizationLogoUrl": "https://validator.spid.gov.it/img/idp-logo.png",
        "SingleSignOnServiceUrlPost": "https://demo.spid.gov.it/validator/samlsso",
        "SingleSignOutServiceUrlPost": "https://demo.spid.gov.it/validator/samlsso",
        "SingleSignOnServiceUrlRedirect": "https://demo.spid.gov.it/validator/samlsso",
        "SingleSignOutServiceUrlRedirect": "https://demo.spid.gov.it/validator/samlsso",
        "Type": "DevelopmentProvider"
      }
    ],
    "Certificate": {
      "Source": "Store/File/Raw/None",
      "Store": {
        "Location": "CurrentUser",
        "Name": "My",
        "FindType": "FindBySubjectName",
        "FindValue": "certificatesubjectname",
        "validOnly": false
      },
      "File": {
        "Path": "certificatefilename.pfx",
        "Password": "password" 
      },
      "Raw": {
        "Certificate": "base64rawcertificate-exportedwithprivatekey",
        "Password": "password"
      }
    },
    "IsLocalValidatorEnabled": false,
    "IsStagingValidatorEnabled": true,
    "EntityId": "https://entityID",
    "AssertionConsumerServiceURL": "https://localhost:5001/signin-spid",
    "AssertionConsumerServiceIndex": 0,
    "AttributeConsumingServiceIndex": 0,
    "RandomIdentityProvidersOrder": false,
    "SecurityLevel": 2,
    "RequestMethod": "Post",
    "IdPRegistryURL": "https://registry.spid.gov.it/entities-idp?&output=json", // opzionale, indica l'indirizzo da cui viene fatto il download dei metadata degli IdP, se omesso il default è il valore indicato
    "CacheIdpMetadata": true, // opzionale, abilita il caching statico del download dei metadata degli IdP dal registry, se omesso il default è true
    "IdpMetadataCacheDurationInMinutes": 1440, // opzionale, indica la durata della cache statica dei metadata degli IdP, se omesso il default è 1440
    "IdpMetadataCacheFilePath": "/var/lib/myapp/idps.json", // opzionale, file usato come copia offline dell'elenco degli IdP (vedi nota sotto), se omesso non viene usato alcun file
    "ClockSkewToleranceInSeconds": 10, // opzionale, tolleranza in secondi sulla verifica di Assertion.Conditions.NotBefore, se omesso il default è 10
    "SignatureValidation": { // opzionale, algoritmi di firma accettati e controllo della struttura delle firme (vedi sezione di upgrade 3.x → 4.x)
      "EnforceSignatureReferenceBinding": true
    }
  }
```

Cache dell'elenco degli IdP:
- L'elenco scaricato dal registro è condiviso da tutta l'applicazione (una voce per ogni `IdPRegistryURL`), anche per il pulsante `<spid-providers>`.
- Un servizio in background (`IdPRegistryRefreshService`, registrato da `AddSpid`) lo scarica all'avvio e lo aggiorna in anticipo, a circa l'80% di `IdpMetadataCacheDurationInMinutes` (con una piccola variazione casuale tra le istanze). Login e pulsante leggono sempre dalla memoria: **finché c'è un elenco, anche scaduto, nessuna richiesta attende il registro**. Se il registro non risponde si continua a usare l'ultimo elenco valido e il download è ritentato ogni minuto circa; il problema è registrato nel log, senza alcun avviso per l'utente. Una risposta vuota o non valida non sostituisce mai l'elenco valido.
- Solo se non c'è alcun elenco (primo avvio, registro non raggiungibile e nessun file offline) la richiesta tenta il download: il login fallisce e il pulsante mostra solo gli IdP configurati a mano, fino al tentativo riuscito (ogni minuto circa). Se l'host non esegue gli hosted service, le richieste scaricano da sole l'elenco alla scadenza.
- `IdpMetadataCacheFilePath` (opzionale) indica il file, uno per ogni configurazione (cioè per registro), in cui viene salvata l'ultima risposta del registro a ogni download riuscito. Al primo utilizzo dopo un riavvio l'elenco viene letto dal file, quindi la prima richiesta non attende alcun download. Il servizio in background controlla subito il file con il registro: l'elenco online prevale sempre, sostituisce quello in memoria e riscrive il file (una differenza è registrata nel log come warning). Se il file è più vecchio di `IdpMetadataCacheDurationInMinutes` viene usato comunque e aggiornato subito. Un file mancante, vuoto, non valido o non autenticabile viene ignorato. La cartella viene creata se manca. Non è usato con `CacheIdpMetadata` impostato a `false`.

> **Importante, requisito di ASP.NET Core Data Protection per `IdpMetadataCacheFilePath`**: il file contiene i certificati di firma degli IdP considerati attendibili, quindi viene cifrato e autenticato con Data Protection e un file modificato da altri non viene accettato. Per questo il file è utilizzabile solo se le chiavi di Data Protection sono **persistenti** e **condivise da tutte le istanze** che usano lo stesso file (per esempio con `PersistKeysToFileSystem`, `PersistKeysToDbContext` o `PersistKeysToStackExchangeRedis`, e lo stesso `SetApplicationName`). Con le chiavi solo in memoria, o diverse tra le istanze o tra un riavvio e l'altro, un'istanza non riesce a leggere il file scritto da un'altra (o da una sua esecuzione precedente): il file viene ignorato con un warning nel log e si ricade sul download dal registro, quindi non si usano mai dati errati, ma il file non serve a nulla. Senza Data Protection il file non viene scritto. Il file non è modificabile a mano e non si può preparare altrove. Con un'app multi-istanza lo stesso key ring serve già per il cookie di stato di SPID.

> **Nota**: i certificati degli IdentityProvider riportati negli esempi sono quelli di test e possono essere scaduti. Per gli IdP di produzione non vanno indicati (sono ricavati in automatico dallo SPID Registry); per Validator e ambienti di test usare il certificato pubblicato nel relativo metadata.

Il campo `Type` dell'IdentityProvider può valere `ProductionProvider`, `StagingProvider` (validator di collaudo) o `DevelopmentProvider` (validator locale/demo): gli IdP `StagingProvider` e `DevelopmentProvider` sono resi disponibili solo se abilitati rispettivamente con `IsStagingValidatorEnabled` e `IsLocalValidatorEnabled`. `SecurityLevel` può valere `1`, `2` (default) o `3` e determina il livello SPID richiesto (`https://www.spid.gov.it/SpidL1`, `SpidL2`, `SpidL3`); `RequestMethod` può valere `Post` (default) o `Redirect` ed è il binding con cui viene inviata la richiesta all'IdP.

La configurazione del certificato del SP avviene specificando nel campo `Source` uno tra i valori `Store/File/Raw/None` (nel caso di `None` non verrà caricato un certificato durante lo startup, ma sarà necessario fornirne uno a runtime, tramite l'uso dei `CustomSpidEvents`, che verranno presentati più nel dettaglio nella sezione successiva) e compilando opportunamente la sezione corrispondente al valore specificato. Le sezioni non usate (quelle cioè corrispondenti agli altri valori) potranno essere tranquillamente eliminate dal file di configurazione, dal momento che non verranno lette.

In alternativa, è possibile configurare tutte le suddette opzioni programmaticamente, dal metodo `AddSpid(options => ...)`.
Gli endpoint di callback per le attività di signin e signout sono impostati di default, rispettivamente, a `/signin-spid` e `/signout-spid` (che, sotto forma di URL assoluta, e quindi comprensivi di schema e hostname, devono essere indicati rispettivamente nei tag `AssertionConsumerService` e `SingleLogoutService` del metadata del SP), ma laddove fosse necessario modificare queste impostazioni, è possibile sovrascriverle (sia da configurazione che da codice) reimpostando le options `CallbackPath` e `RemoteSignOutPath`.
I valori di AssertionConsumerServiceIndex e AssertionConsumerServiceURL sono mutuamente esclusivi, è possibile indicare l'uno o l'altro, ma l'indicazione di entrambi causa la restituzione del codice di errore n.16 da parte dell'IdentityProvider.

# Login e logout
Il login si avvia con una `Challenge` sullo schema `SpidDefaults.AuthenticationScheme`, il logout con una `SignOut`. L'IdentityProvider da usare viene indicato nel parametro di query `idpName` (il `Name` configurato per l'IdP) della richiesta che esegue la `Challenge`: il TagHelper `spid-providers` aggiunge già `idpname=<Name>` al `challenge-url`.

```csharp
public IActionResult Login()
    => Challenge(new AuthenticationProperties { RedirectUri = "/home/loggedin" }, SpidDefaults.AuthenticationScheme);

public IActionResult Logout()
    => SignOut(new AuthenticationProperties { RedirectUri = "/home/loggedout" }, SpidDefaults.AuthenticationScheme);
```

(l'azione di login viene quindi chiamata, ad esempio, con `/home/login?idpName=Validator`). Per il logout è necessario aggiungere al `SignOut` anche lo schema dei cookie, se si vuole terminare anche la sessione locale: `SignOut(props, CookieAuthenticationDefaults.AuthenticationScheme, SpidDefaults.AuthenticationScheme)`.

Dopo il login i dati dell'utente sono disponibili come claim del `ClaimsPrincipal`, leggibili con i metodi di estensione `FindFirst`/`FindFirstValue` e l'enum `SpidClaimTypes`:

```csharp
var fiscalNumber = User.FindFirstValue(SpidClaimTypes.FiscalNumber);
```

I claim disponibili sono: `Name`, `FamilyName`, `FiscalNumber`, `RawFiscalNumber`, `Email`, `DigitalAddress`, `Mail`, `Address`, `CompanyName`, `CountyOfBirth`, `DateOfBirth`, `ExpirationDate`, `Gender`, `IdCard`, `IvaCode`, `MobilePhone`, `PlaceOfBirth`, `RegisteredOffice`, `SpidCode`, `CompanyFiscalNumber`, `DomicileStreetAddress`, `DomicilePostalCode`, `DomicileMunicipality`, `DomicileProvince`, `DomicileNation`. Sono valorizzati solo gli attributi richiesti nell'`AttributeConsumingService` del metadata (campo `ClaimTypes`) e restituiti dall'IdP.

# Opzioni
Oltre a quelle viste nella sezione di configurazione, `SpidOptions` espone le seguenti opzioni (impostabili da codice e, dove indicato, anche da configurazione):

| Opzione | Default | Descrizione |
| --- | --- | --- |
| `CallbackPath` | `/signin-spid` | Endpoint che riceve la Response di login dell'IdP. |
| `RemoteSignOutPath` | `/signout-spid` | Endpoint che riceve le richieste e le risposte di logout dell'IdP. |
| `SignOutScheme` | schema di `SignIn` | Schema usato per terminare la sessione locale in seguito a un logout remoto. |
| `SkipUnrecognizedRequests` | `true` da configurazione, `false` da codice | Se `true`, le richieste al `CallbackPath` che non contengono una risposta SPID vengono lasciate passare agli altri middleware. |
| `AllowUnsolicitedLogins` | `false` | Consente risposte non precedute da una richiesta (non conforme al protocollo SPID, sconsigliato). |
| `UseTokenLifetime` | `false` da configurazione, `true` da codice | La durata della sessione segue quella dell'asserzione. |
| `PrincipalNameClaimType` | `Email` | Claim usato come nome del `ClaimsPrincipal` (solo da codice). |
| `DefaultLanguage` | `it` | Lingua di default dei metadata. |
| `ServiceProvidersMetadataEndpointsBasePath` | `/metadata-spid` | Percorso base degli endpoint dei metadata (solo da codice). |
| `SignatureValidation` | vedi upgrade 3.x → 4.x | Algoritmi di firma accettati e controllo della struttura delle firme. |

Gli eventi disponibili in `SpidOptions.Events` (o da override di `SpidEvents`) sono: `OnTokenCreating` (personalizza i parametri della richiesta prima della sua creazione), `OnRedirectToIdentityProvider` (prima dell'invio all'IdP), `OnMessageReceived` (alla ricezione di una Response o di un messaggio di logout), `OnAuthenticationSuccess`, `OnAuthenticationFailed` e `OnRemoteSignOut`.

# Punti d'estensione
E' possibile intercettare le varie fasi di esecuzione del RemoteAuthenticator, effettuando l'override degli eventi esposti dalla option Events, ed eventualmente utilizzare la DependencyInjection per avere a disposizione i vari servizi configurati nella webapp.
Questo torna utile sia in fase di inspection delle request e delle response da/verso SPID, sia per personalizzare, a runtime, alcuni parametri per la generazione della richiesta SAML (ad esempio nel caso in cui si voglia implementare la multitenancy). Ad esempio

```csharp
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews();
    services
        .AddAuthentication(o => {
            o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultChallengeScheme = SpidDefaults.AuthenticationScheme;
        })
        .AddSpid(o => {
            o.Events.OnTokenCreating = async (s) => await s.HttpContext.RequestServices.GetRequiredService<CustomSpidEvents>().TokenCreating(s);
            o.Events.OnAuthenticationSuccess = async (s) => await s.HttpContext.RequestServices.GetRequiredService<CustomSpidEvents>().AuthenticationSuccess(s);
            o.LoadFromConfiguration(Configuration);
        })
        .AddCookie();
    services.AddScoped<CustomSpidEvents>();
}

.....

public class CustomSpidEvents : SpidEvents
{
    private readonly IMyService _myService;
    public CustomSpidEvents(IMyService myService)
    {
        _myService = myService;
    }

    public override Task TokenCreating(SecurityTokenCreatingContext context)
    {
        var customConfig = _myService.ReadMyCustomConfigFromWhereverYouWant();
        context.TokenOptions.EntityId = customConfig.EntityId;
        context.TokenOptions.AssertionConsumerServiceIndex = customConfig.AssertionConsumerServiceIndex;
        context.TokenOptions.AttributeConsumingServiceIndex = customConfig.AttributeConsumingServiceIndex;
        context.TokenOptions.Certificate = customConfig.Certificate;
        context.TokenOptions.SecurityLevel = customConfig.SecurityLevel;
        context.TokenOptions.RequestMethod = customConfig.RequestMethod;

        return base.TokenCreating(context);
    }
    
    public override Task AuthenticationSuccess(AuthenticationSuccessContext context)
    {
        var principal = context.AuthenticationTicket.Principal;
	
	// Recupero dati provenienti da Spid da ClaimsPrincipal
        var spidCode = principal.FindFirst(SpidClaimTypes.SpidCode);
        var name = principal.FindFirst(SpidClaimTypes.Name);
        var surname = principal.FindFirst(SpidClaimTypes.FamilyName);
        var email = principal.FindFirst(SpidClaimTypes.Email);
        var fiscalCode = principal.FindFirst(SpidClaimTypes.FiscalNumber);
        // ............etc........
	
        return base.AuthenticationSuccess(context);
    }

}
```


# Generazione Metadata Service Provider
La libreria è dotata della possibilità di generare dinamicamente dei metadata per Service Provider conformi con i seguenti profili:

- spid-sp-public: Public Spid SP
- spid-sp-private: Private Spid SP
- spid-sp-ag-public-full: Public Spid SP Aggregatore Full
- spid-sp-ag-public-lite: Public Spid SP Aggregatore Lite
- spid-sp-op-public-full: Public Spid SP Gestore Full
- spid-sp-op-public-lite: Public Spid SP Gestore Lite

E' possibile aggiungere nuovi ServiceProvider sia in maniera procedurale, in fase di `Startup`, come segue:

```csharp
.AddSpid(o =>
{
    o.LoadFromConfiguration(Configuration);
    o.ServiceProviders.AddRange(GetServiceProviders(o));
})

......

private List<Authentication.Models.ServiceProviders.ServiceProvider> GetServiceProviders(SpidOptions o)
{
    return new List<Authentication.Models.ServiceProviders.ServiceProvider>(){
	    new Authentication.Models.ServiceProviders.ServiceProviderPublic()
	    {
		FileName = "metadata.xml",
		Certificate = o.Certificate,
		Id = Guid.NewGuid(), // Questa impostazione è solo di esempio, per i metadata reali è necessario mantenere sempre lo stesso Id
		EntityId = "https://spid.asfweb.it/",
		SingleLogoutServiceLocations = new List<SingleLogoutService>() {
		    new SingleLogoutService() {
			Location = "https://localhost:5001/signout-spid",
			ProtocolBinding = ProtocolBinding.POST
		    }
		    ..... // 1 o più
		},
		AssertionConsumerServices = new System.Collections.Generic.List<AssertionConsumerService>() {
		    new AssertionConsumerService() {
			Index = 0,
			IsDefault = true,
			Location = "https://localhost:5001/signin-spid",
			ProtocolBinding = ProtocolBinding.POST
		    }
		    ..... // 1 o più
		},
		AttributeConsumingServices = new System.Collections.Generic.List<AttributeConsumingService>() {
		    new AttributeConsumingService() {
			Index = 0,
			ServiceName = "Service 1",
			ServiceDescription = "Service 1",
			ClaimTypes = new SpidClaimTypes[] {
			    SpidClaimTypes.Name,
			    SpidClaimTypes.FamilyName,
			    SpidClaimTypes.FiscalNumber,
			    SpidClaimTypes.Email
			    ..........
			}
		    },
		    ..... // 1 o più
		},
		OrganizationName = "Organizzazione fittizia per il collaudo",
		OrganizationDisplayName = "Organizzazione fittizia per il collaudo",
		OrganizationURL = "https://www.asfweb.it/",
		VatNumber = "IT01261280620",
		EmailAddress = "info@asfweb.it",
		TelephoneNumber = "+3908241748276",
		IPACode = "__aggrsint"
	    },
.......
```
sia utilizzando una classe che implementa l'interfaccia `IServiceProvidersFactory` e configurandola come segue:

```csharp
.AddSpid(o =>
{
    o.LoadFromConfiguration(Configuration);
})
.AddServiceProvidersFactory<ServiceProvidersFactory>();

........

public class ServiceProvidersFactory : IServiceProvidersFactory
{
	public Task<List<ServiceProvider>> GetServiceProviders()
	    => Task.FromResult(new List<ServiceProvider>() {
		new Authentication.Models.ServiceProviders.ServiceProviderPublicFullAggregator()
		{
..............
```

Infine, per poter esporre gli endpoint dei metadata relativi ai Service Provider registrati, sarà necessario aggiungere la seguente riga:
```csharp
app.AddSpidSPMetadataEndpoints();
```

Tutti i metadata generati vengono automaticamente esposti su endpoint diversi, che hanno come BasePath `/metadata-spid` (ad esempio, un metadata definito con NomeFile = `metadata.xml` verrà esposto sull'endpoint `/metadata-spid/metadata.xml`): il BasePath può essere cambiato, sovrascrivendo la proprietà `ServiceProvidersMetadataEndpointsBasePath` sulle SpidOptions nello `Startup.cs`.

All'interno dell'esempio `1_SimpleSPWebApp` è presente un ServiceProvider di esempio per ogni tipologia di profilo, sia configurato in maniera procedurale, sia tramite `IServiceProvidersFactory`.

# Log Handling
Dalla versione 2.0.0 è possibile specificare un custom LogHandler al fine di implementare la strategia di salvataggio dei Log di Request/Response che si preferisce.
E' sufficiente implementare la seguente classe:

```csharp
public class LogHandler : ILogHandler
{
    public Task LogPostRequest(PostRequest request)
    {
        // Persist your request
    }

    public Task LogPostResponse(PostResponse response)
    {
        // Persist your response
    }

    public Task LogRedirectRequest(RedirectRequest request)
    {
        // Persist your request
    }

    public Task LogRedirectResponse(RedirectResponse response)
    {
        // Persist your response
    }
}
```

ed effettuare l'opportuna registrazione nello Startup come segue:

```csharp
services.AddAuthentication(/* ... */)
                .AddSpid(/* ... */)
                .AddLogHandler<LogHandler>()
                /* add other Spid-related services.... */;
```

# Error Handling
La libreria può, in qualunque fase (sia in fase di creazione della Request sia in fase di gestione della Response), sollevare eccezioni. 

Le eccezioni sollevate sono tutte del tipo `SpidException` la quale contiene 3 proprietà: 

- **Message** : proprietà che contiene il messaggio di errore localizzato di cui, alcuni di questi, sono formulati in accordo con quanto richiesto dalle specifiche SPID: può essere utilizzato per mostrare un messaggio di errore agli utenti finali.
- **SpidErrorCode** : proprietà che contiene i tipi di errore rilevati dalla libreria. I codici da 0 a 111 riguardano le segnalazioni di errori che vengono verificati durante la procedura di onboarding. I codici dal 1000 in poi sono relativi a possibili segnalazioni di errore fatte dalla libreria durante la fase di configurazione o la verifica delle informazioni scambiate nella procedura di autenticazione. Questa proprietà è utile nel caso in cui si volessero creare dei messaggi di errore personalizzati per determinate casistiche che non sono soggette a verifica puntuale durante il processo di onboarding. ESEMPIO: 

  I codici di errore *Anomalia19, Anomalia20, Anomalia21, Anomalia22, Anomalia23 e Anomalia25* viene restituito un messaggio di errore specifico mentre per i restanti codici viene restituito un messaggio generico. Se si vuole personalizzare questo messaggio generico, è necessario fare in modo che risulti chiaro all'utente finale.  
- **Reason** : proprietà che contiene un messaggio di errore localizzato il quale specifica meglio l'origine dell'errore. Questo messaggio fornisce informazioni allo sviluppatore per cui può risultare utile per operazioni di logging.

 É possibile gestire le eccezioni (ad esempio per la visualizzazione) utilizzando il normale flusso previsto per AspNetCore. L'esempio seguente fa uso del middleware di ExceptionHandling di AspNetCore.

```csharp
public void Configure(IApplicationBuilder app, IHostEnvironment env)
{
    ...
    app.UseExceptionHandler("/Home/Error");
    ...
}

.......

// HomeController
[AllowAnonymous]
public async Task<IActionResult> Error()
{
    var exceptionHandlerPathFeature =
        HttpContext.Features.Get<IExceptionHandlerPathFeature>();

    string errorMessage = string.Empty;

    if (exceptionHandlerPathFeature?.Error != null)
    {
        var messages = FromHierarchy(exceptionHandlerPathFeature?.Error, ex => ex.InnerException)
            .Select(ex => ex.Message)
            .ToList();
        errorMessage = String.Join(" ", messages);
    }

    return View(new ErrorViewModel
    {
        RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier,
        Message = errorMessage
    });
}

private IEnumerable<TSource> FromHierarchy<TSource>(TSource source,
            Func<TSource, TSource> nextItem,
            Func<TSource, bool> canContinue)
{
    for (var current = source; canContinue(current); current = nextItem(current))
    {
        yield return current;
    }
}

private IEnumerable<TSource> FromHierarchy<TSource>(TSource source,
    Func<TSource, TSource> nextItem)
    where TSource : class
{
    return FromHierarchy(source, nextItem, s => s != null);
}
```

# eIDAS
Dalla versione 1.3.0 in poi la libreria supporta anche la login con eIDAS. Per utilizzare tale modalità è sufficiente aggiungere la sezione "Eidas" all'interno del file di configurazione, come segue:

```
  "Spid": {
  ......
  },
  "Eidas": {
    "EntityId": "https://sp-proxy.pre.eid.gov.it/spproxy/idpit",
    "Name": "Eidas",
    "OrganizationName": "eIDAS Test/PreProduzione",
    "OrganizationDisplayName": "eIDAS Test/PreProduzione",
    "X509SigningCertificate": "MIIE9DCCA1ygAwIBAgIJALwGssYCzsxcMA0GCSqGSIb3DQEBCwUAMIGpMQswCQYDVQQGEwJJVDEtMCsGA1UECgwkQWdlbnppYSBwZXIgbCdJdGFsaWEgRGlnaXRhbGUgLSBBZ0lEMSwwKgYDVQQLDCNGSUNFUCBQcmUtcHJvZHVjdGlvbiBJbmZyYXN0cnVjdHVyZTE9MDsGA1UEAww0UHVibGljIEFkbWluaXN0cmF0aW9uIFNQIFBST1hZIElEUC1JVCBTQU1MIFNpZ25hdHVyZTAeFw0yMjExMTQxNjEyNDJaFw0yNDExMTMxNjEyNDJaMIGpMQswCQYDVQQGEwJJVDEtMCsGA1UECgwkQWdlbnppYSBwZXIgbCdJdGFsaWEgRGlnaXRhbGUgLSBBZ0lEMSwwKgYDVQQLDCNGSUNFUCBQcmUtcHJvZHVjdGlvbiBJbmZyYXN0cnVjdHVyZTE9MDsGA1UEAww0UHVibGljIEFkbWluaXN0cmF0aW9uIFNQIFBST1hZIElEUC1JVCBTQU1MIFNpZ25hdHVyZTCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAL+1tL5BHYhUVg5XlUYN95ZL4G+c76u6I1GzqO6io3F+bNhkJ8cU+6s2TuRccskKFaYQX5HYusvKgh/CpgaHWUKtAdHHfLDuAtsM9JR5rh3UelsfFpEc39bQVIuC0mFVoVHrYKLqVyNad8CnuEloJg54aEiWdpirLSYowfKVlUy5exMbaTtqNo7qzVaZf922dxwRrUZz8MHSqbyKfvZPt9Sxfea8GsnEcnKp8aHxge6x8Q3ot8GTPtoebdgXCA4rP6N5kwwVFJ8glpEsST9VahCNcxyEVbKLVfWzELvWn6huPjwG4LPpSC2rSYshFbDTH3VppAlxs75tRM+r0ekv2i8KIp05sgdYkXEGRy6F79SPcsoYVySI1QAyGncrusOAhpFm5ilkPRHlTnmWmXBw/eowSd6uOLg3nLWqDQlRAGVNokKJzgbDN80OHCQiryYUmeu7Hcm2QDjnn4aZD6vO0fL1IWdKC7egsFjEDpN0+WrnXXoFFZDhp4FbVgFPDdwzCwIDAQABox0wGzAMBgNVHRMBAf8EAjAAMAsGA1UdDwQEAwIGwDANBgkqhkiG9w0BAQsFAAOCAYEAUNVv9U/bUwmn+qLrnN+eWAVtXsRBMfPdnbv7tvr8HsTJlvIK65CCHIxSMWs8Efs34DvgR6ZuOcTRvT3cXTfS5plKHI+EWLBFTTm0WloEr2MSI9Lb/Ss7A+MGRzA5HQb8vY7xKel20fHtSqcGLV0qnKc3VRhM0Yh9CBTdOJfpryexMDynlqRf9jxNJD73Rifo7XmIHQcw01D7TVSe/q58V71XuzX4WzAD+bNtDXcjPTCKOJeLHJhuAC9jGfEHwZsuMXYZphXVUa6QbyccRqZDFZagUk6esstexC9m/s3OnmF9nWqDKrQawi1AKGIZhr7mI0s/CzUEXgFvkPdEMvdzaIUF9sG6FNrK8D/NAQVztMduoEwY2p+GbyQysOd9eZgQspQ5S3de5GBsUQpqTuv3nzqKscjMCeKmSFMoJsC5DaRK4fVEXGmZqOniJbeS/C0SmKjtSnIQ5xo8Gy5ZhcRl+FCTCPClABXT6EwMC7Dco6uAA17XNEWRjZK4lnmUNJiq",
    "OrganizationLogoUrl": "https://www.eid.gov.it/assets/img/logo-eIDAS-login.svg",
    "SingleSignOnServiceUrlPost": "https://sp-proxy.pre.eid.gov.it/spproxy/samlsso",
    "SingleSignOutServiceUrlPost": "https://sp-proxy.pre.eid.gov.it/spproxy/samlslo",
    "SingleSignOnServiceUrlRedirect": "https://sp-proxy.pre.eid.gov.it/spproxy/samlsso",
    "SingleSignOutServiceUrlRedirect": "https://sp-proxy.pre.eid.gov.it/spproxy/samlslo",
    "AttributeConsumingServiceIndex": 99 // Or 100
  }
```

All'interno della configurazione dell'IdentityProvider è possibile specificare il valore di `AttributeConsumingServiceIndex` (99 o 100, come riportato nei metadata) da utilizzare per costruire la request, valore che sovrascrive (per eIDAS) il valore di default specificato nella sezione `Spid`.
Per renderizzare il pulsante "Login with eIDAS" è sufficiente aggiungere il seguente codice alla view Razor.

```razor
@using SPID.AspNetCore.Authentication
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
@addTagHelper *, SPID.AspNetCore.Authentication
@{
	ViewData["Title"] = "Login Page";
}
@section styles {
	<style eidas></style>
}
<div class="text-center">
	<h1 class="display-4">Welcome</h1>
	<eidas-button challenge-url="/home/login" size="Medium" circle-image-type="ywb" class="text-left"></eidas-button>
</div>
```

Il tag `eidas-button` prevede, oltre agli attributi già definiti per il pulsante SPID (come `size` e `challenge-url`), un attributo `circle-image-type`, che definisce le diverse tipologie di pulsanti eIDAS che è possibile renderizzare, e i valori che può assumere sono `db, lb, ybw, ywb`.


# Compatibilità con Bootstrap
Se la WebApp utilizza Bootstrap, è necessario aggiungere la seguente classe al fine di visualizzare correttamente il pulsante "Entra con SPID"

```css
.spid-idp-button * {
  box-sizing: content-box;
}
```

# Esempi
All'interno della cartella `samples` è possibile trovare alcune implementazioni esemplificative di webapp che fanno uso della libreria:

- 1_SimpleSPWebApp: semplice webapp AspNetCore MVC che utilizza Spid come sistema di login esterno
- 3_RazorPages: semplice webapp AspNetCore con RazorPages che utilizza Spid come sistema di login esterno

Questi esempi sono solo esemplificativi dell'integrazione con la libreria, non devono essere utilizzati "as-is" in ambienti di produzione.

# Compliance
La libreria è stata oggetto di collaudo da parte di AGID, sia per soluzioni come ServiceProvider che come Aggregatore, ha superato tutti i test di [spid-sp-test](https://github.com/italia/spid-sp-test) (che è integrata in CI, è possibile vedere i log nelle actions), ed è compliant con le direttive specificate negli avvisi SPID.

# Upgrade dalla versione 3.x alla 4.x
La versione 4.0.0 introduce le seguenti modifiche, alcune delle quali non retrocompatibili:

- **Framework supportati**: `net11.0`, `net10.0`, `net9.0` e `net8.0`. Sono stati rimossi `net7.0` e `net6.0`, non più supportati da Microsoft: chi li utilizza deve restare sulla versione 3.x oppure migrare a un framework supportato.
- **Firme dei metodi**: `SpidOptions.GetIdentityProviders` accetta ora un `CancellationToken` opzionale, e `SamlHandler.ValidateAuthnResponse` un parametro opzionale `clockSkewTolerance`. Le chiamate esistenti compilano senza modifiche, ma le applicazioni già compilate che li invocano direttamente vanno ricompilate.
- **Nuova opzione `ClockSkewToleranceInSeconds`** (default `10`): tolleranza, in secondi, applicata alla verifica che `Assertion.Conditions.NotBefore` non sia nel futuro, per assorbire piccole differenze di orologio tra IdP e Service Provider. Con `0` la tolleranza è disattivata. Può essere indicata nella sezione di settings insieme alle altre opzioni, ad esempio:
  ```json
  "ClockSkewToleranceInSeconds": 10 // opzionale, se omesso il default è 10
  ```
- **Cookie di stato**: il cookie `Spid.Properties` è ora emesso con `HttpOnly` (oltre a `Secure` e `SameSite=None`): è letto solo dal server quando l'IdP rimanda la risposta, quindi non è più accessibile da JavaScript. Eventuali workaround che lo leggono o lo cancellano via script non funzionano più.
- **Caricamento dei certificati**: su .NET 9 e successivi i certificati PKCS#12 vengono caricati con `X509CertificateLoader` e senza persistere la chiave privata, evitando l'errore `CryptographicException: Keyset does not exist`. Su .NET 8 il comportamento è invariato.
- **Metadata degli aggregatori privati**: il contatto `billing` non riporta più l'attributo `spid:entityType`, in conformità all'Avviso AgID n. 19 (l'attributo è previsto solo per i contatti con `contactType` `other`).
- **Sicurezza**: la firma della `LogoutResponse` viene verificata con i certificati dell'IdP (prima veniva usata la chiave inclusa nel messaggio) e `SamlHandler.ValidateLogoutResponse` richiede quindi anche l'`IdentityProvider`. Le firme con algoritmi deboli (SHA-1 e inferiori) vengono rifiutate: sono accettati RSA con SHA-256, SHA-384 e SHA-512. I messaggi XML contenenti un `DOCTYPE` non vengono più elaborati.
- **Verifica delle firme (`SignatureValidation`)**: la verifica della firma controlla ora anche la struttura del messaggio, come difesa dagli attacchi di tipo *XML signature wrapping*: ogni `Assertion` deve essere figlia diretta dell'elemento radice e firmata con una firma che referenzia il proprio `ID`, non sono ammesse firme in altre posizioni e gli `ID` referenziati devono essere univoci; un messaggio senza `Assertion` (ad esempio la `LogoutResponse`) deve essere firmato sulla radice. Gli algoritmi accettati sono configurabili: di default RSA con SHA-256, SHA-384, SHA-512 e digest SHA-256/384/512. Per un IdP particolare è possibile estendere l'elenco (sconsigliato per gli algoritmi deboli) o disattivare il controllo di struttura:
  ```json
  "SignatureValidation": {
    "AllowedSignatureAlgorithms": [ "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" ], // opzionale
    "AllowedDigestAlgorithms": [ "http://www.w3.org/2001/04/xmlenc#sha256" ], // opzionale
    "EnforceSignatureReferenceBinding": true // opzionale, default true
  }
  ```
  Le stesse opzioni sono disponibili nella proprietà `SignatureValidation` di `SpidOptions`.
- **Esempi**: gli esempi sono ora su `net11.0` e fanno riferimento al progetto della libreria presente nel repository. L'esempio `2_IdentityServer` è stato rimosso, perché basato su IdentityServer4, non più mantenuto e con vulnerabilità note.
- **Correzioni**: il metodo `GetIdentityProviders` non modifica più la lista degli IdP presente nelle opzioni (che cresceva a ogni chiamata), e l'assenza della `LogoutRequest` nel cookie di sessione genera una `SpidException` con codice `SpidPropertiesNotFound` invece di una `KeyNotFoundException`.
- **Dipendenze**: aggiornate all'ultima versione disponibile per ciascun framework, inclusa `System.Security.Cryptography.Xml` (vulnerabilità note nelle versioni 8.0.2 e precedenti).

# Upgrade dalla versione 2.x alla 3.x
A partire dalla versione 3.0.0 è stato modificato l'insieme di eccezioni lanciate dalla libreria, con l'introduzione del tipo SpidException. Per il suo utilizzo e la sua gestione si rimanda alla [relativa sezione della documentazione](#error-handling).

# Upgrade dalla versione 1.x alla 2.x
A partire dalla versione 2.0.0 è stato introdotto il discovery automatizzato degli IdentityProvider di produzione, non è più necessario quindi includerli nelle settings, ma verrà utilizzato l'endpoint dello SPID Registry per il discovery.
Inoltre è stata migliorata la gestione dei Log e degli SpidEvents.

Di seguito le modifiche agli appsettings:
- Sezione Eidas e "IdentityProvider" di Sviluppo/Collaudo
  - Aggiunte le property "EntityId", "X509SigningCertificate", "SingleSignOnServiceUrlPost", "SingleSignOutServiceUrlPost", "SingleSignOnServiceUrlRedirect", "SingleSignOutServiceUrlRedirect"
  - Eliminate le property "OrganizationUrlMetadata", "OrganizationUrl", "SingleSignOnServiceUrl", "SingleSignOutServiceUrl", "Method", "SecurityLevel"
- Eliminati gli IdentityProvider di produzione, il discovery verrà effettuato in automatico dalla libreria
- Sezione root, aggiunte le property "SecurityLevel" (default "2"), "RequestMethod" (default "POST"), "IdPRegistryURL" (default "https://registry.spid.gov.it/entities-idp?&output=json")

Di seguito le modifiche agli SpidEvents:
- Aggiunte le property "SecurityLevel" e "RequestMethod" all'oggetto "SecurityTokenCreatingOptions", che viene iniettato nello SpidEvent "OnTokenCreating". Effettuando l'override di queste nuove property è possibile specificare, per request, il SecurityLevel e il RequestMethod desiderati. In caso contrario verranno utilizzati i valori di default o quelli specificati nella root della sezione di settings riportati sopra.

E' stata aggiunta la possibilità di specificare un custom LogHandler, come riportato nella sezione dedicata.

# Test e conformità

Il progetto `SPID.AspNetCore.Authentication.Tests` (xUnit v3 su Microsoft.Testing.Platform) esegue, senza strumenti esterni, i controlli di conformità del collaudo (metadata, AuthnRequest e Response, come in `spid-sp-test`) e i test dell'handler, su net8.0, net9.0, net10.0 e net11.0.

```
cd src
dotnet test --solution SPID.AspNetCore.Authentication.slnx
```

Per la coverage (cobertura) del codice critico:

```
dotnet test --solution SPID.AspNetCore.Authentication.slnx --framework net10.0 --coverage --coverage-output-format cobertura --coverage-settings <percorso assoluto di SPID.AspNetCore.Authentication.Tests/coverage.config>
```

La pipeline GitHub esegue gli stessi test, verifica che la coverage sia almeno dell'80% e lancia `spid-sp-test` sul sample. La pubblicazione NuGet parte da un tag `vX.Y.Z` (workflow `publish.yml`).

# Authors
* [Daniele Giallonardo](https://github.com/danielegiallonardo) (maintainer) - [Stefano Mostarda](https://github.com/sm15455)
