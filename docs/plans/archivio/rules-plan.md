# Parte A: piano del motore delle regole

**Obiettivo:** `crates/tripwarden-rules`, il motore della sezione 7 del [progetto](../../superpowers/specs/2026-12-27-tripwarden-design.md). Riceve eventi e restituisce segnalazioni nuove o aggiornate, secondo le [definizioni delle regole](../../rules.md).

**Come è fatto:** tre parti separate.

- `definitions`: tabelle (nomi, pesi, estensioni) e funzioni senza stato che riconoscono cartelle, comandi ed esclusioni.
- `engine`: memoria di processi, file, avvii automatici ed esclusioni; produce gli indizi e li unisce in gruppi.
- `actions`: azioni proposte ed elementi ignorati.

**Dipendenze:** solo `tripwarden-core`; nei test anche `tripwarden-replay` e `serde_json`.

## Decisioni

Dove i documenti lasciano libertà:

- **Windows\Temp** è scrivibile da tutti: per separatori, legami tra file e imitazione dei nomi non conta come `Windows`. Per le azioni invece sì: lì dentro non si propone mai nulla sui file.
- **Ora di un indizio:** quella del comportamento (avvio del processo, modifica), anche se i fatti sul file arrivano dopo. Un'analisi del file porta invece l'ora in cui è arrivata, e si unisce agli indizi già noti di quel programma anche se è lenta.
- **Stesso file, entro 10 minuti** (sezione 7): due avvii dello stesso programma, non Microsoft e fuori da `Windows`, formano una sola segnalazione.
- **Fatti sul file senza processo noto:** l'indizio riguarda il file; se poco dopo arriva l'avvio, passa al processo con lo stesso `id`.
- **Opzioni di PowerShell:** si leggono come fa PowerShell, fermandosi a `-Command`, `-File` o al primo argomento libero. Così `-e` passato a uno script non conta. `-w 1` equivale a `-w hidden`.
- **Shell come separatore:** vale la condizione del punto 3 di `rules.md`, senza richiedere la firma, perché `bash` spesso non è firmato.
- **Una cartella ignorata** non vale per avvii automatici ed esclusioni: lì si ignora solo l'elemento preciso, come da tabella.
- **Voce ricreata o ritrovata:** lo stesso avvio automatico, la stessa esclusione o Defender spento non generano doppioni. Se la segnalazione precedente è scaduta, la nuova la sostituisce tramite `supersedes`.
- **Una segnalazione si ripubblica solo se cambia**, anche nelle azioni: per esempio quando un processo termina.
- **Azioni solo su ciò che la segnalazione elenca:** un interprete avviato dal programma sospetto, ma non citato da alcun indizio, non viene proposto per la chiusura. L'utente non deve confermare un'azione su un programma che non vede.
- **`known-malware` con firma Microsoft:** nessuna azione. Un file di Windows in un elenco di malware è più probabilmente un errore dell'elenco.
- **Orologio del PC spostato:** la memoria si svuota in base all'ora più recente vista, e in ogni caso ha limiti fissi.

## Passo 1: definizioni

Ramo `rules-definitions`.

- [x] Crate nuovo in `default-members`, tabella delle regole con i pesi
- [x] Riconoscimento delle cartelle: insolita, scrivibile, di sistema, con cartelle reali configurabili
- [x] Riconoscimento dei nomi: interpreti, documenti, strumenti abusati, nomi di Windows, separatori
- [x] Riconoscimento dei comandi: nascosto, scarica ed esegue, indirizzo passato a un interprete
- [x] Riconoscimento delle esclusioni ampie: percorso, estensione, processo
- [x] Controlli superati e PR aperta

## Passo 2: motore, gruppi e livelli

Ramo `rules-engine`, a partire dal passo 1.

- [x] Memoria di processi e file, con PID riutilizzati ed eventi fuori ordine
- [x] Tutte le regole, anche quando i fatti arrivano dopo l'avvio
- [x] Gruppi: capostipite, separatori, shell, 10 minuti, legame tramite file, sospetti
- [x] Livelli, unione di gruppi con `supersedes`, aggiornamento con lo stesso `id`
- [x] Limiti di memoria e scadenze
- [x] Tutti gli scenari danno il risultato atteso
- [x] Controlli superati e PR aperta

## Passo 3: azioni, elementi ignorati e prestazioni

Ramo `rules-actions`, a partire dal passo 2.

- [x] Azioni proposte e divieti
- [x] Elementi ignorati per ogni regola
- [x] Prova ripetibile: almeno 100.000 eventi al secondo e memoria limitata con milioni di eventi
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
