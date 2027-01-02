# Changelog

Tutte le modifiche rilevanti del progetto sono documentate in questo file.
Il formato si basa su [Keep a Changelog](https://keepachangelog.com/it-IT/1.1.0/) e il progetto adotta il [Versionamento Semantico](https://semver.org/lang/it/).

## [4.1.2]

### Corretto
- La `LogoutResponse` firmata nella query string (binding HTTP-Redirect, parametri `SigAlg` e `Signature`) viene ora verificata con i certificati di firma del metadata dell'IdP. Prima veniva rifiutata anche se corretta e l'utente restava collegato all'applicazione.
- Una richiesta al `RemoteSignOutPath` senza `SAMLResponse`, ad esempio se l'indirizzo viene aperto a mano, passa al middleware successivo invece di terminare con un errore 500.
- Nell'elenco del pulsante "Entra con SPID" il nome dell'IdP compare una sola volta nel testo per gli screen reader ed è usato anche come testo alternativo del logo, al posto del codice (la partita IVA per gli IdP del registro).

## [4.1.1]

### Sicurezza
- La verifica delle firme dei messaggi ricevuti richiede ora un tempo proporzionale alla loro dimensione. Prima un messaggio con molte firme, costruito ad arte, impegnava la CPU per un tempo quadratico, prima ancora che la firma potesse essere rifiutata (denial of service). La verifica si ferma inoltre alla prima firma non valida.
- Il limite di 1 MiB sui messaggi SAML ricevuti, finora applicato al redirect binding, vale anche per il POST binding.
- Una `LogoutResponse` deve essere firmata: prima veniva accettata una risposta non firmata contenente una `Assertion` firmata.

## [4.1.0]

### Corretto
- La cache dell'elenco degli IdP del registro è ora condivisa da tutta l'applicazione (una voce per ogni `IdPRegistryURL`). Dalla 4.0.0 era un campo di istanza di `SpidOptions` e il tag helper `spid-providers`, che riceve opzioni nuove a ogni richiesta, scaricava il registro a ogni pagina.
- Se il registro non risponde viene usato l'ultimo elenco valido, con un nuovo tentativo dopo circa un minuto, invece di far fallire login e pulsante. Una risposta vuota o non valida non sostituisce più l'elenco.

### Aggiunto
- Servizio in background (`IdPRegistryRefreshService`) che scarica l'elenco degli IdP all'avvio e lo aggiorna in anticipo (circa all'80% della durata della cache): le richieste leggono dalla memoria e non attendono il registro finché c'è un elenco, anche scaduto.
- Opzione `IdpMetadataCacheFilePath`: file opzionale in cui viene salvato l'elenco degli IdP a ogni download. Al primo utilizzo dopo un riavvio l'elenco è letto dal file, senza attendere il registro, e subito verificato con il registro, che prevale. Il file è protetto con ASP.NET Core Data Protection: richiede chiavi persistenti e condivise tra le istanze, altrimenti viene ignorato.

## [4.0.1]

### Sicurezza
- La dimensione dei messaggi SAML del redirect binding, una volta decompressi, è limitata a 1 MiB: i messaggi vengono decompressi prima di qualsiasi validazione e una richiesta piccola poteva allocare molta memoria.

### Modificato
- Aggiornate le GitHub Actions alle ultime versioni major e rivista la policy di sicurezza (`SECURITY.md`).

## [4.0.0]

Nuova major, con modifiche non retrocompatibili. Le istruzioni per l'aggiornamento dalla 3.x alla 4.x sono nella sezione "Upgrade" del [README](README.md).

### Aggiunto
- Supporto a .NET 11, 10, 9 e 8 (rimossi i framework non più supportati).
- Progetto di test xUnit v3 (Microsoft.Testing.Platform) con i controlli di conformità del collaudo, eseguito in pipeline con soglia di coverage dell'80%.
- Opzioni per la verifica delle firme (`SignatureValidationOptions`).
- Pipeline di build, test, conformità (`spid-sp-test`) e pubblicazione NuGet da tag.

### Modificato
- Gestione centralizzata delle dipendenze (`Directory.Packages.props`) e soluzione in formato `.slnx`.
- Il cookie di stato è emesso con `HttpOnly`.

### Corretto
- Difetti emersi dai nuovi test (asserzioni senza `AttributeStatement`, controllo di `IssueInstant`) e rafforzamento della validazione delle firme. Il dettaglio è nella pull request di rilascio.
