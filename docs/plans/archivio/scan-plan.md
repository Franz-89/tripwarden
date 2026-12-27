# Parte C: piano dell'analisi di un file

**Obiettivo:** `crates/tripwarden-scan`. Riceve il contenuto di un file, lo confronta con regole YARA e restituisce una `FileAnalysis`. È una libreria più un programma che il servizio avvierà con privilegi ridotti.

**Come è fatto:**

- `rules`: compilazione delle regole, salvataggio e caricamento del risultato.
- `analysis`: analisi di un contenuto con limiti di dimensione e di tempo.
- `main`: il programma, che riceve richieste su standard input.

**Dipendenze:** `tripwarden-core`, `yara-x`, `sha2`, `serde`, `serde_json`.

## Verifiche sulle fonti (2026-12-27)

**YARA Forge**, pubblicazione `20261227`, pacchetti scaricati e misurati:

| Pacchetto | Compresso | Testo | Regole | `score` 75 o più | `score` più basso |
|---|---:|---:|---:|---:|---:|
| core | 1,74 MB | 7,8 MB | 5.091 | 4.875 | 65 |
| extended | 3,59 MB | 17,6 MB | 10.871 | 9.764 | 50 |
| full | 3,94 MB | 19,7 MB | 11.876 | 9.912 | 40 |

- **Indirizzo stabile:** `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip`; dentro, `packages/core/yara-rules-core.yar`. GitHub pubblica l'impronta SHA-256 di ogni file. Pubblicazione settimanale. Fonte: [YARA Forge](https://github.com/YARAHQ/yara-forge).
- **`score`** è un numero intero in tutte le regole. Nel pacchetto core 4.673 regole su 5.091 valgono esattamente 75: la soglia del progetto le rende quasi tutte medie. Per la [guida di stile](https://github.com/Neo23x0/YARA-Style-Guide) da cui il campo deriva, 60-79 è "sospetto" e da 80 in su è un riscontro diretto.
- **Licenze** (core): Detection Rule License 1.1 per 1.767 regole, BSD 970, Apache 2.0 138, GPL 129, MIT 22, altre minori; 2.065 senza licenza dichiarata. Le regole si scaricano sul PC dell'utente e non entrano nel repository. La Detection Rule License chiede che i messaggi basati su una regola ne conservino l'autore.

**YARA-X** 1.25.0, licenza BSD-3-Clause, richiede Rust 1.95:

- Una regola non valida viene scartata e le altre dello stesso testo restano. Eccezione: una stringa mai chiusa fa perdere tutto ciò che la segue.
- Il limite di tempo è arrotondato al secondo e la documentazione avverte che può essere superato.
- Il risultato compilato **non è sicuro se alterato**: un solo byte cambiato può causare un `panic` durante l'analisi ([segnalazione 910](https://github.com/VirusTotal/yara-x/issues/910)). Serve la versione 1.25.0 o successiva per tre [correzioni di sicurezza](https://github.com/VirusTotal/yara-x/security/advisories).
- Pacchetto core sul Mac di prova: compilazione 0,8 s con 174 MB, caricamento 0,26 s, analisi di 64 MB in 0,3 s con 123 MB in tutto.

## Decisioni

- **Moduli YARA:** solo quelli che le regole di YARA Forge usano (`pe`, `dotnet`, `elf`, `hash`, `math`, `string`, `console`). Meno codice esposto a file ostili.
- **File compilato:** intestazione propria con versione e impronta SHA-256, controllata prima di caricarlo. Riconosce i danni, non una sostituzione voluta: la cartella deve essere scrivibile solo dal servizio.
- **Compilazione nello stesso programma**, con `--compile`: usa molta memoria e interpreta testo scaricato, quindi non deve avvenire nel servizio.
- **Oltre 64 MB:** il contenuto si legge e si scarta senza conservarlo, così la richiesta successiva resta leggibile.
- **Doppio limite di tempo:** 10 s li applica YARA-X; se li supera di 5 s, il programma risponde `NotAnalyzed` e termina.
- **Un `panic` durante l'analisi** diventa `NotAnalyzed`.
- **Corrispondenze:** al massimo 100 per file, prima le più pesanti.

## Passo 1: regole e analisi

Ramo `scan-analysis`.

- [x] Compilazione con regole scartate e segnalate
- [x] Salvataggio e caricamento, con danni e versioni diverse riconosciuti
- [x] Analisi: impronta, corrispondenze, peso da `score`
- [x] Limiti di dimensione e di tempo; casi: vuoto, intestazioni incoerenti, regola lentissima
- [x] Controlli superati e PR aperta

## Passo 2: programma

Ramo `scan-program`, a partire dal passo 1.

- [x] Protocollo su standard input e output
- [x] Casi: richiesta non valida, contenuto più corto del dichiarato, oltre il limite, 30 s senza richieste
- [x] `--compile`
- [x] Prova a mano con il pacchetto core di YARA Forge, fuori dal repository
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
