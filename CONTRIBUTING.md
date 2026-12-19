# Contribuire

Grazie per l'interesse. I contributi (segnalazioni, correzioni, documentazione) sono benvenuti.

## Segnalazioni
- Prima di aprire una issue cerca tra quelle esistenti.
- Per un bug indica la versione della libreria, il framework .NET e, se possibile, i passi per riprodurlo e il messaggio di errore.
- Le vulnerabilità vanno segnalate seguendo [SECURITY.md](SECURITY.md), non in una issue pubblica.

## Pull request
1. Crea un branch da `main`.
2. Mantieni la modifica focalizzata e aggiungi o aggiorna i test (`SPID.AspNetCore.Authentication.Tests`).
3. Aggiorna `CHANGELOG.md` e, se cambia il comportamento, il README.
4. Verifica in locale, dalla cartella `src`:

```
dotnet build SPID.AspNetCore.Authentication.slnx -c Release
dotnet test --solution SPID.AspNetCore.Authentication.slnx -c Release
dotnet format SPID.AspNetCore.Authentication.slnx --verify-no-changes
```

Il build tratta i warning come errori. La pipeline esegue gli stessi controlli, verifica la coverage minima dell'80% e lancia `spid-sp-test`.

## Licenza
Contribuendo accetti che il tuo contributo sia rilasciato con la licenza MIT del progetto. Partecipando rispetti il [Codice di condotta](CODE_OF_CONDUCT.md).
