# Parte F: piano dei messaggi tra servizio e interfaccia

**Obiettivo:** `crates/tripwarden-protocol`. Tipi, lettura e scrittura dei messaggi su `Read` e `Write` qualsiasi, e la decisione su chi può chiedere che cosa.

**Come è fatto:**

- `frame`: un messaggio, cioè lunghezza su 4 byte little endian e JSON; saluto iniziale con la versione.
- `request`: le richieste e i permessi.
- `response`: le risposte, le novità e i codici di errore.

**Dipendenze:** `tripwarden-core`, `serde`, `serde_json`.

## Decisioni

**Messaggi**
- Massimo 1 MiB per una richiesta, 8 MiB per una risposta, 4 KiB per il saluto. Il limite si controlla prima di allocare, e la memoria cresce solo con i byte arrivati davvero.
- Chi scrive prepara tutto il messaggio e controlla la dimensione prima di inviare il primo byte: un messaggio troppo grande non lascia la connessione a metà.
- Connessione chiusa prima del primo byte: fine normale. Chiusa dopo: errore distinto.
- Dopo un errore di lettura la connessione si chiude, perché non si sa dove inizia il messaggio successivo.
- **Saluto:** ognuno dichiara la propria versione, in una forma che non cambierà nelle versioni future. Versioni diverse: errore con entrambi i numeri.

**Richieste**
- Ogni richiesta ha un numero scelto da chi chiede, ripetuto nella risposta. Le novità arrivano tra una risposta e l'altra e non hanno numero.
- Un campo sconosciuto rifiuta la richiesta: potrebbe essere una condizione che il servizio non capisce.
- `needs_administrator()` e `authorize()` usano un `match` senza caso generico.
- Chi vuole ignorare qualcosa indica segnalazione, revisione e posizione dell'indizio, e se vale per l'elemento o per la sua cartella. Come per le azioni, mai un percorso.
- Quarantena, elementi ignorati ed esecuzioni si indicano con il loro numero.
- Impostazioni: solo quelle già decise dal progetto e che riguardano il servizio: sola osservazione, registrazione completa degli script, elenchi di impronte, regole YARA. La chiave di abuse.ch è un segreto e nessuna richiesta la trasporta.

**Risposte**
- Ogni elenco, compresi elementi ignorati e quarantena, è fatto di pagine di riassunti (al massimo 100 voci e mai oltre la dimensione di un messaggio); il dettaglio si chiede per una segnalazione alla volta.
- Gli errori sono codici, senza testo.

## Passo 1: messaggi e saluto

Ramo `protocol-frame`.

- [x] Lettura e scrittura con limiti; lunghezza falsa, zero, enorme
- [x] Saluto e versione diversa
- [x] JSON non valido, annidato in profondità, connessione chiusa a ogni byte
- [x] Controlli superati e PR aperta

## Passo 2: richieste, risposte e permessi

Ramo `protocol-requests`, a partire dal passo 1.

- [x] Richieste e risposte, con campi sconosciuti rifiutati
- [x] Permessi: ogni richiesta provata con entrambi i ruoli
- [x] Pagine entro il limite di una risposta
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
