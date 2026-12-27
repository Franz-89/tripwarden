# Secondo giro di lavoro per il secondo agente

Per l'agente Claude sul Mac. **Prima** si completano le correzioni della [prima revisione](review-1.md), poi queste quattro parti.

**Obiettivo:** le parti del servizio che non dipendono da Windows. Il primo agente le collega al sistema reale e le prova.

**Limite:** qui si scrive e si prova solo sul Mac. Compilazione, test e misure per Windows spettano al primo agente: nelle PR non dichiarare mai verificato qualcosa su Windows.

## Prima di iniziare

- Leggi [Lavoro affidato al secondo agente](second-agent.md): confini, modo di lavorare e consegna valgono anche qui.
- Rileggi le sezioni 5, 8 e 13 del [progetto](../superpowers/specs/2026-12-27-tripwarden-design.md) e "Azioni proposte" nelle [regole](../rules.md).
- **Ramo di partenza:** `initial-development`. **Rami tuoi:** `store-…`, `protocol-…`, `quarantine-…`, `actions-…`, una PR per passo verso `initial-development`. Non unire le PR.
- **Puoi creare:** `crates/tripwarden-store`, `crates/tripwarden-protocol`, `crates/tripwarden-quarantine`, `crates/tripwarden-actions` e i loro piani. Nel `Cargo.toml` alla radice solo le righe dei tuoi crate e delle tue dipendenze.
- **Non toccare:** `tripwarden-core`, `tripwarden-win`, `tripwarden`, `tripwarden-replay`, `xtask`, i workflow, gli scenari esistenti, `docs/rules.md` e il progetto. Se serve un tipo condiviso, PR separata `Core: …`.
- Ordine: E, F, G, H. E, F e G sono indipendenti; H usa solo `tripwarden-core`.

Tutto ciò che si legge da disco o da un altro processo può essere danneggiato o ostile: niente `panic`, limiti di dimensione prima di allocare, errori distinti. Nessuna chiamata a Windows, nessun `unsafe`, l'ora arriva sempre da chi chiama.

## E. Archivio: `tripwarden-store`

Conserva ciò che deve sopravvivere a un riavvio, in una cartella che solo il servizio può scrivere.

**Contenuto**
- Segnalazioni, per `id`, con un numero di **revisione** che cresce a ogni modifica, e stato: aperta, risolta, ignorata, sostituita da un'altra (`supersedes`).
- Ultimo `id` usato: il motore riparte da quello successivo, anche se le segnalazioni vecchie sono state eliminate.
- Elementi ignorati (`IgnoreEntry`), con la data.
- Cronologia delle azioni: esito di ogni passo e dati per annullarlo, come byte opachi fino a 1 MB.
- Ultimo inventario noto: `Vec<AutostartEntry>` ed esclusioni `Vec<(ExclusionKind, String)>`.

**Decisioni prese**
- Un diario in righe JSON a cui si aggiunge soltanto, più un'istantanea. Ogni riga ha lunghezza e controllo d'integrità. Un'ultima riga incompleta si scarta e si segnala; una riga rovinata nel mezzo non fa perdere le altre.
- L'istantanea si scrive con un nome nuovo e poi si passa a quella: Windows non sostituisce un file aperto. Si riscrive quando il diario supera 8 MB.
- Versione del formato nella prima riga. Una versione più recente dà errore e il file non si modifica.
- Limiti: 2.000 segnalazioni, 90 giorni per quelle chiuse. Le aperte e i dati per annullare non si eliminano mai in silenzio: se manca spazio, errore.
- `flush` esplicito e `sync_data` prima di dichiarare salvata un'azione.

**Casi obbligatori:** interruzione dopo ogni singola scrittura, simulata troncando il file a ogni byte dell'ultima operazione; disco pieno; file vuoto; due istantanee; `id` mai riutilizzati.

## F. Messaggi tra servizio e interfaccia: `tripwarden-protocol`

Tipi, lettura e scrittura su `Read` e `Write` qualsiasi. La named pipe e il controllo dell'identità di chi si collega sono del primo agente.

**Decisioni prese**
- Un messaggio: lunghezza su 4 byte little endian, poi JSON. Massimo 1 MB per una richiesta, 8 MB per una risposta. Il primo scambio dichiara la versione.
- Le richieste sono un `enum`, non stringhe: ognuna dichiara `needs_administrator()` con un `match` senza caso generico, e il compilatore obbliga a deciderlo per ogni richiesta nuova.

| Richiesta | Amministratore |
|---|---|
| Stato, elenco segnalazioni a pagine, una segnalazione, cronologia, elementi ignorati, elenco della quarantena | No |
| Iscriversi alle novità; avviare o interrompere `Controlla ora` | No |
| Eseguire azioni, annullare un'azione, ripristinare dalla quarantena, eliminare dalla quarantena | Sì |
| Aggiungere o togliere un elemento ignorato, cambiare impostazioni, fermare la protezione | Sì |

- Una richiesta di azione contiene `id` della segnalazione, **revisione** vista dall'utente e posizioni delle azioni scelte. Mai percorsi, comandi o processi. Se la revisione è cambiata la risposta è `Changed`, e l'interfaccia mostra di nuovo la segnalazione.
- Le risposte di errore sono codici, senza testo libero preso dagli eventi.
- Una funzione pura `authorize(request, caller) -> Result<(), Refused>` con `caller` amministratore o utente normale.

**Casi obbligatori:** lunghezza falsa, zero, enorme; JSON annidato in profondità; campi sconosciuti; versione diversa; connessione chiusa a metà; ogni richiesta provata con entrambi i ruoli.

## G. Formato della quarantena: `tripwarden-quarantine`

Un contenitore che non si può eseguire, che Defender non riconosce come malware e da cui il file originale torna **identico**.

**Decisioni prese**
- Intestazione con numero magico, versione, lunghezza e controllo d'integrità; poi i metadati in JSON; poi il contenuto cifrato con ChaCha20. La chiave da 32 byte la fornisce chi chiama e sta nell'intestazione: serve a rendere il contenuto inerte, non a tenerlo segreto. Scriverlo nella documentazione.
- Metadati: percorso originale, SHA-256, dimensione, date, attributi, permessi come byte opachi (al massimo 64 KB), flussi alternativi elencati per nome con il loro contenuto (al massimo 1 MB in tutto), `id` della segnalazione, ora.
- Scrittura e lettura a blocchi, memoria costante. Fino a 4 GB.
- `seal(reader, metadata, key, writer) -> Sealed` ricalcola l'impronta mentre scrive: se è diversa da quella attesa, errore. `open(reader, writer)` verifica tutto e dichiara riuscito il ripristino solo alla fine.

**Casi obbligatori:** file vuoto; un byte cambiato in ogni zona; file che cambia durante la lettura; contenitore troncato; metadati enormi. Il test su EICAR compone il testo al momento e verifica che non compaia nel contenitore.

## H. Esecuzione delle azioni: `tripwarden-actions`

Decide ordine, controlli ed esito. Il sistema reale sta dietro questo `trait`, che il primo agente implementa su Windows:

```rust
pub trait System {
    fn terminate(&mut self, process: &ProcessKey) -> Result<Done, Failure>;
    fn quarantine(&mut self, path: &WinPath, sha256: &Sha256) -> Result<Done, Failure>;
    fn remove_autostart(&mut self, entry: &AutostartEntry) -> Result<Done, Failure>;
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<Done, Failure>;
    fn enable_defender(&mut self) -> Result<Done, Failure>;
    fn undo(&mut self, undo: &[u8]) -> Result<(), Failure>;
}
pub struct Done { pub undo: Option<Vec<u8>> }        // None: cannot be undone
pub enum Failure { AlreadyGone, Changed, Refused, Managed, NotAllowed, Other(i32) }
```

**Decisioni prese**
- `plan(&Finding, chosen: &[usize]) -> Plan`: ordine fisso, cioè processi, file, avvii automatici, esclusioni, Defender. Doppioni uniti. Una posizione inesistente rifiuta tutto il piano.
- **Le azioni vietate si controllano di nuovo qui**, anche se il motore non dovrebbe proporle: firma Microsoft o sconosciuta, impronta sconosciuta, percorso in `Windows` o `lossy`, processi critici. Le cartelle di sistema arrivano da chi chiama.
- `run(plan, system, record)`: `record` è chiamata **prima** di ogni passo e dopo il suo esito, così dopo un'interruzione si sa che cosa era in corso. Se `record` fallisce prima del passo, il passo non si esegue.
- Un passo fallito non ferma gli altri. `AlreadyGone` conta come riuscito, e lo dice.
- `undo` in ordine inverso; ogni passo si annulla una volta sola; la chiusura di un processo non si annulla.
- `resume(history)`: elenca i passi rimasti a metà. Non riprova nulla da solo.

**Casi obbligatori:** ogni passo che fallisce in ogni posizione; interruzione prima e dopo ogni passo; piano vuoto; azioni vietate costruite a mano; annullamento parziale; annullare due volte.

## Che cosa significa finito

- Ogni parte ha piano archiviato, test dei casi elencati, `fmt`, `clippy` e `cargo test` verdi sul Mac e PR con la consegna descritta in [second-agent.md](second-agent.md#consegna-di-ogni-parte).
- La PR elenca ciò che resta da verificare su Windows.

## Che cosa verifica dopo il primo agente su Windows

- Compilazione e test di tutte le parti insieme.
- E: sostituzione dei file con un antivirus attivo, spegnimento improvviso in macchina virtuale.
- F: named pipe reale, ruoli reali, richiesta di conferma di amministratore.
- G: Defender non segnala il contenitore; permessi, date e flussi alternativi tornano identici.
- H: implementazione di `System` in macchina virtuale.
