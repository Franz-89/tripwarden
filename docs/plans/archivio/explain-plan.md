# Parte D: piano delle spiegazioni

**Obiettivo:** `crates/tripwarden-explain`. Trasforma una segnalazione in un testo che chiunque può capire, senza dati personali, in italiano e in inglese. Prepara anche la richiesta facoltativa all'AI.

**Come è fatto:**

- `clean`: toglie ciò che può ingannare chi legge (caratteri di controllo e di direzione) e accorcia i testi lunghissimi.
- `redact`: sostituisce dati personali e segreti con segnaposto.
- `explain`: titolo, frase, sequenza, dettagli e azioni. I testi stanno in `texts/it.json` e `texts/en.json`.
- `request`: testo per l'AI, descrizione del comando, lettura della risposta.

**Dipendenze:** `tripwarden-core`, `serde`, `serde_json`.

## Programmi AI verificati (2026-12-27)

Si offre un programma solo se la documentazione ufficiale permette di escludere **tutti** gli strumenti e l'accesso ai file.

| Programma | Esito | Motivo |
|---|---|---|
| Claude Code | Offerto, dalla versione 2.1.299 | `--tools ""` toglie gli strumenti, `--disallowedTools "*"` li vieta tutti, `--safe-mode` esclude istruzioni, componenti aggiuntivi, hook e server MCP senza toccare l'accesso dell'utente ([opzioni](https://code.claude.com/docs/en/cli-reference), [modalità sicura](https://code.claude.com/docs/en/debug-your-config)) |
| Codex | Non offerto | Nessun modo documentato per togliere tutti gli strumenti; `apply_patch` resta disponibile ([configurazione](https://learn.chatgpt.com/docs/config-file/config-reference), [codice](https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/spec_plan.rs)) |
| Gemini CLI | Non offerto | Un `@percorso` nel testo legge file senza passare dagli strumenti ([codice](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/ui/hooks/atCommandProcessor.ts)) |
| `agy` | Non offerto | Lettura e scrittura nella cartella di lavoro sono sempre permesse ([permessi](https://antigravity.google/docs/cli/permissions)) |

- Anche in Claude Code un `@percorso` nel testo può allegare un file. Le variabili `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` e `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` lo impediscono e sono obbligatorie ([variabili](https://code.claude.com/docs/en/env-vars)). In più, il testo inviato non contiene mai il carattere `@`.
- `--bare` non si usa: non funziona con l'abbonamento dell'utente e lascia attivi alcuni strumenti.
- Le impostazioni imposte da un'organizzazione restano attive: su quei PC il programma non si offre.
- Prova del 2026-12-27 con la versione 2.1.322 e queste opzioni: nessuno strumento e nessun server MCP attivi. Non verificati la risposta e il comportamento di `@`, perché l'accesso era scaduto.

## Decisioni

- **Un solo testo, sempre oscurato.** Quello sullo schermo e quello inviato all'AI sono gli stessi: ciò che si copia o si invia è sempre sicuro.
- **Cartella di un utente:** si oscura il nome dopo `Users`, qualunque sia, anche se diverso da quello ricevuto o abbreviato (`NOME~1`).
- **Segreti:** valori dopo parole come `password`, `token`, `key`; credenziali negli indirizzi; chiavi dal prefisso noto; sequenze lunghe che mescolano lettere e cifre; testo codificato passato a PowerShell. In caso di dubbio si oscura.
- **Ora:** il fuso arriva come scostamento da UTC, perché il crate non conosce le regole dell'ora legale.
- **Dato mancante:** si dice "sconosciuto", mai si omette.
- **La risposta dell'AI** è testo semplice, ripulito e accorciato. Non contiene azioni e non tocca il livello di rischio.

## Passo 1: pulizia e oscuramento

Ramo `explain-redaction`.

- [x] Caratteri di controllo e di direzione, testi lunghissimi
- [x] Nomi, email, indirizzi privati, identificativi di Windows
- [x] Segreti nella riga di comando
- [x] Controlli superati e PR aperta

## Passo 2: spiegazione

Ramo `explain-findings`, a partire dal passo 1.

- [x] File dei testi in italiano e in inglese, con le stesse voci
- [x] Titolo, frase, sequenza, dettagli e azioni per ogni regola
- [x] Dati mancanti, testi ostili, segnalazioni con molti indizi
- [x] Controlli superati e PR aperta

## Passo 3: richiesta all'AI

Ramo `explain-request`, a partire dal passo 2.

- [x] Testo con le parti non attendibili delimitate
- [x] Descrizione del comando per Claude Code
- [x] Risposta letta come semplice parere
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
