# Changelog

Tutte le modifiche rilevanti del progetto sono documentate in questo file.
Il formato si basa su [Keep a Changelog](https://keepachangelog.com/it-IT/1.1.0/) e il progetto adotta il [Versionamento Semantico](https://semver.org/lang/it/).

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
