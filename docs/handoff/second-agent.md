# Lavoro affidato al secondo agente

Per un agente Claude che lavora su un Mac. Il primo agente lavora su Windows: raccoglie gli eventi, esegue le azioni e prova tutto sul sistema reale. Tu costruisci quattro parti che non dipendono da Windows. Vi coordinate solo tramite questo repository.

Tripwarden è un programma **difensivo**. Non serve e non si usa mai malware vero: solo eventi inventati e file innocui creati dai test.

> **Stato:** le parti A, B, C e D sono consegnate. Le correzioni da fare sono nella [prima revisione](review-1.md); dopo viene il [secondo giro di lavoro](second-round.md), con la sua [revisione](review-2.md). Ora il lavoro è nel [terzo giro](third-round.md).

## Da leggere, in quest'ordine

1. Questo documento.
2. [Documento di progetto](../superpowers/specs/2026-12-27-tripwarden-design.md): è approvato dall'utente ed è l'autorità. Per te contano le sezioni 1-3, 5, 7, 9, 11 e 12.
3. [Definizioni delle regole](../rules.md): termini, condizioni, gruppi, azioni. Per la parte A è vincolante quanto il progetto.
4. `crates/tripwarden-core/src/`: i tipi condivisi e il formato degli eventi.
5. `crates/tripwarden-replay/` e `scenarios/`: come si prova un motore senza Windows. Usa la libreria come `dev-dependency`; il programma da terminale resta com'è. `check` confronta livello massimo e regole, non i gruppi: per quelli scrivi test tuoi.
6. [Misure](../bench.md): quanto costa oggi la raccolta. Il tuo codice non deve sprecare quel margine.

## Cosa costruire

Un crate nuovo per parte. A e B sono indipendenti e vengono per prime, anche in parallelo; poi C e D.

### A. Regole: `crates/tripwarden-rules`

Il motore della sezione 7: implementa `Engine` di `tripwarden-core`, con le [definizioni delle regole](../rules.md). Riceve eventi, restituisce segnalazioni nuove o aggiornate.

- **Riceve anche:** le cartelle di sistema, gli elementi ignorati e i separatori aggiunti dall'utente.
- Regole e pesi in una tabella separata dal motore. Il motore non legge l'orologio: usa l'ora degli eventi.
- **Livello di un gruppo**, contando ogni regola una volta sola:
  - almeno un indizio forte, oppure uno medio insieme a un'altra regola qualsiasi: `High`;
  - un solo indizio medio, oppure due o più regole deboli: `Review`;
  - una sola regola debole: `Info`.
- **Ordine degli eventi:** quasi cronologico, non garantito. Un evento può arrivare fino a circa 2 s dopo altri più recenti, e un processo figlio prima del padre: in quel caso `parent` può essere `None` e il figlio resta un gruppo a sé: è accettato. I test con eventi fuori ordine stanno nel tuo crate, perché gli scenari sono in ordine di tempo.
- **Significato dei dati:** `Signature::Invalid` vale come programma non firmato; `signature: None` è sconosciuto e non fa scattare le regole sui programmi non firmati. `Change::Present` è un elemento trovato da `Controlla ora`: le regole valgono, ma l'ora non si usa per collegarlo ad altro. `Change::Removed` non è mai un indizio.
- Ogni segnalazione riporta in `programs` i processi citati dagli indizi, in `files` i file citati ma non avviati, e in `detail` il nome dato dalla fonte: minaccia, famiglia o regola YARA.
- **Casi obbligatori:**
  - tutti gli scenari in `scenarios/` danno il risultato atteso;
  - indizi dello stesso programma o dei suoi discendenti si sommano entro 10 minuti, non oltre;
  - per gli avvii automatici il legame è il file, senza limite di tempo;
  - due programmi avviati dallo stesso terminale non finiscono nello stesso gruppo;
  - la stessa regola conta una sola volta per gruppo;
  - PID riutilizzato: i due processi restano distinti;
  - un dato `None` non vale né come prova né come assoluzione;
  - fatti sul file arrivati dopo l'avvio del processo: la segnalazione si aggiorna con lo stesso `id`;
  - una cartella ignorata non copre mai le regole forti;
  - le azioni proposte non contengono mai file con firma Microsoft, file in `C:\Windows` o percorsi con `lossy == true`.
- **Risorse:** memoria limitata con milioni di eventi, dimenticando i processi terminati e gli indizi scaduti. Obiettivo: 100.000 eventi al secondo o più, misurati con un test di prestazioni ripetibile.

### B. Elenchi di malware noti: `crates/tripwarden-intel`

Implementa `HashLookup`.

- **Lettura:** esportazione di MalwareBazaar con le impronte SHA-256. Prima di scrivere codice, verifica sul sito ufficiale formato, condizioni d'uso e necessità della chiave, e riporta le fonti nel piano. Nessun elenco reale nel repository: i test ne creano di finti.
- **Indice su disco:** compatto, ordinato, consultabile senza caricarlo tutto in memoria. Con 2 milioni di impronte: al massimo 80 MB su disco, 5 MB di memoria privata, 1 ms per ricerca. Il nome della famiglia non si conserva: `KnownMalware.name` è `None`.
- **Aggiornamento:** scarica al massimo una volta al giorno, tramite un'interfaccia fornita da chi chiama, così i test non usano la rete. Il nuovo indice si usa solo se è completo. Windows non permette di sostituire un file aperto: ogni indice ha un nome nuovo con la data, all'apertura si sceglie l'ultimo valido e i vecchi si eliminano quando possibile.
- **Casi obbligatori:** elenco vuoto, troncato, con righe non valide, molto più piccolo del precedente (sospetto: si tiene il vecchio e si segnala); disco pieno; indice corrotto o di versione diversa, riconosciuto all'apertura; chiave mancante o rifiutata.
- La chiave dell'utente non compare mai in log, errori o file del repository.

### C. Analisi di un file: `crates/tripwarden-scan`

L'analizzatore della sezione 5, senza la parte che lo avvia con privilegi ridotti: quella è del primo agente.

- **Riceve:** il contenuto del file, mai il permesso di aprirlo, e le regole YARA compilate. **Restituisce:** `FileAnalysis`, con `known` sempre `None`. La struttura dell'eseguibile la esaminano le regole YARA: non serve un risultato separato.
- Motore YARA-X. Compilazione delle regole separata dall'analisi, con risultato riutilizzabile. Una regola non valida viene scartata e segnalata, senza bloccare le altre.
- Peso di una corrispondenza dai metadati della regola: `score` da 75 in su è medio, tutto il resto è debole. Verifica che YARA Forge usi davvero questo campo.
- Limiti della sezione 5: 64 MB e 10 s li applichi tu; i 300 MB di memoria li impone il primo agente al processo. Oltre i limiti l'esito è `NotAnalyzed`, mai "nessuna corrispondenza".
- Programma `tripwarden-scan --rules <file compilato>`. Richiesta su standard input: una riga JSON `{"id":1,"path":"...","size":123}` seguita da `size` byte. Risposta su standard output, una riga: `{"id":1,"analysis":{...}}` oppure `{"id":1,"error":"..."}`. Il percorso è solo un'etichetta. Dopo una richiesta non interpretabile il programma termina con errore, perché non può sapere dove inizia la successiva. Termina anche dopo 30 s senza richieste.
- **Casi obbligatori:** file vuoto, più corto di `size`, più grande del limite; eseguibile con intestazioni incoerenti; regola lentissima; richiesta non valida. Nessun input deve causare un `panic`.
- Verifica formato, licenze e dimensioni delle regole di YARA Forge e riporta le fonti nel piano. Le regole si scaricano sul PC dell'utente: nel repository solo regole di prova scritte da te.

### D. Spiegazioni: `crates/tripwarden-explain`

- **Riceve** solo una `Finding`, che contiene già programmi, comandi e firme, e un contesto dato da chi chiama: nome utente, nome del PC, ora attuale, fuso orario, lingua. **Restituisce** titolo, frase semplice, sequenza degli eventi, dettagli tecnici e descrizione di ogni azione, in italiano e in inglese. I testi stanno in file separati dal codice. Esempio di tono nella sezione 10 del progetto.
- **Oscuramento:** nome utente, nome del PC, email, indirizzi IP privati, chiavi e password sulla riga di comando diventano segnaposto. In caso di dubbio si oscura.
- **Ultimo passo, la richiesta all'AI** (sezione 9): prepara il testo già oscurato e interpreta la risposta come semplice parere. Le frasi provenienti da eventi sono delimitate e dichiarate non attendibili. Il crate non avvia programmi: descrive il comando, lo eseguirà l'interfaccia. Verifica nella documentazione ufficiale con quali opzioni Claude, Codex e Gemini da terminale funzionano senza strumenti e senza accesso ai file; chi non lo garantisce non viene offerto.
- **Casi obbligatori:** testo ostile che imita istruzioni, testo lunghissimo, caratteri di controllo e di direzione del testo, dati mancanti detti come "sconosciuto".

## Confini

- Non modificare `tripwarden-core`, `tripwarden-replay`, `tripwarden-win`, `tripwarden`, `xtask`, `scenarios` esistenti e i workflow. Puoi aggiungere scenari nuovi.
- Se un tipo condiviso non basta, o uno scenario ti sembra sbagliato, apri una PR piccola e separata con titolo `Core: ...` e spiega perché. Non aggirare il limite.
- `Cargo.toml` alla radice: aggiungi solo il tuo crate a `default-members` e le tue dipendenze. In caso di conflitto unisci `initial-development` nel tuo ramo.
- Dipendenze poche, mantenute, con licenza compatibile con `MIT OR Apache-2.0`.
- Niente chiamate a Windows, niente `std::path` per i percorsi di Windows, niente orologio di sistema dentro la logica.

## Come lavorare

- Parti da `initial-development`. Un ramo per passo, con nomi che iniziano per `rules-`, `intel-`, `scan-` o `explain-`, e una PR verso `initial-development`. Mai lavorare su `main`, `master` o `develop`. Niente worktree e niente force push.
- **Non unire le tue PR.** Il primo agente le prova su Windows e poi le unisce, o commenta che cosa non va. Intanto prosegui con la parte indipendente, o apri il ramo successivo a partire dal precedente.
- Per ogni parte scrivi prima un piano in italiano, `docs/plans/<parte>-plan.md`, con passi `- [ ]` da spuntare appena verificati. Nell'ultima PR della parte spostalo in `docs/plans/archivio/`.
- Codice, commenti e commit in inglese. Prima il test, poi il codice. Codice semplice e diretto: niente strati generici o funzioni usate una volta sola.
- Prima di ogni commit: `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`. Sul Mac i comandi senza `--workspace` riguardano solo i crate comuni.
- Il repository è pubblico: niente dati personali, percorsi reali, chiavi o segreti in codice, documenti, commit e PR. Per i commit usa l'indirizzo `noreply` di GitHub.
- Su Windows, Defender controlla anche questo repository. Comandi inerti, domini `.invalid`, e campioni come EICAR composti dal test al momento, mai salvati.

## Consegna di ogni parte

La descrizione dell'ultima PR riporta:
- le funzioni pubbliche da usare, con un esempio breve;
- cosa è stato provato e su quali sistemi, con le misure richieste;
- decisioni prese dove il progetto lasciava libertà;
- cosa resta aperto e cosa serve dal primo agente.

Se una scelta invia dati, elimina qualcosa o cambia ciò che l'utente vede, e il progetto non la risolve, chiedi all'utente.
