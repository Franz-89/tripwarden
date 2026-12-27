# Tripwarden: piano della raccolta completa

> **Per chi esegue:** usare superpowers:subagent-driven-development o superpowers:executing-plans, un compito alla volta. I passi usano `- [ ]`.

**Obiettivo:** raccogliere tutti gli eventi della sezione 6 del progetto, non solo i processi, nello stesso formato che il motore delle regole si aspetta.

**Architettura:** un `Collector` in `tripwarden-win` unisce le fonti e consegna `Event` di `tripwarden-core`. Ogni fonte ha una parte pura (interpretazione e confronto, provata su ogni sistema) e una parte sottile che parla con Windows. `record` diventa un semplice utilizzatore del `Collector`; il servizio lo sarà nel piano successivo.

**Tecnologie:** quelle attuali. Nuove dipendenze solo se indispensabili.

**Progetto:** [documento approvato](../superpowers/specs/2026-12-27-tripwarden-design.md), [definizioni delle regole](../rules.md)

## Vincoli globali

- Quelli del [piano precedente](archivio/foundation-plan.md): CPU sotto l'1% di un core, codice in inglese, nessun `panic` su dati esterni, nessuna perdita in silenzio, nessun dato personale nel repository.
- La raccolta **legge soltanto**: non modifica registro, attività pianificate, servizi o impostazioni di Defender.
- I test sul PC di sviluppo non creano veri avvii automatici né esclusioni: usano chiavi e cartelle di prova. Il resto si prova nella macchina virtuale.
- Una fonte che non si apre non ferma le altre: è segnalata nello stato.

## Attenzione particolare

- Molte modifiche insieme, come durante un'installazione: notifiche unite, nessuna modifica persa. (Compito 4)
- Un avvio automatico modificato e non creato: un `Removed` e un `Added`. (Compito 2)
- Comandi senza virgolette con spazi (`C:\Program Files\App\a.exe -x`), con variabili o relativi: file corretto oppure `None`, mai un'ipotesi. (Compito 2)
- Registro eventi svuotato o ruotato mentre lo si legge: si riparte dal primo disponibile e si segnala. (Compito 3)
- Utente che accede dopo l'avvio: le sue chiavi e la sua cartella di avvio vengono aggiunte. (Compito 4)

## Compito 1: `Collector`

**File:** creare `crates/tripwarden-win/src/{collector.rs,facts_worker.rs}`; ridurre `crates/tripwarden/src/main.rs`.

**Fornisce:**

```rust
pub struct CollectorOptions { pub session: String, pub facts: bool }
pub struct SourceStatus { pub name: &'static str, pub error: Option<String> }
pub struct CollectorStats { pub received: u64, pub lost: u64, pub undecoded: u64 }
impl Collector {
    pub fn start(options: CollectorOptions, events: SyncSender<Event>) -> Result<Self, TraceError>;
    pub fn status(&self) -> Vec<SourceStatus>;
    pub fn stats(&self) -> Result<CollectorStats, TraceError>;
    pub fn stop(self) -> Result<CollectorStats, TraceError>;
}
```

- [x] Spostare da `main.rs` tabella dei processi, conversione in `Event`, calcolo dei fatti e conteggio delle perdite. `record` conserva opzioni e riepilogo, che `xtask` legge.
- [x] Se il canale è pieno l'evento è contato e segnalato con `EventsLost` appena torna spazio, non solo alla fine.
- [x] I fatti di un file si reinviano se il programma si avvia ed è passata almeno un'ora dall'ultimo invio, senza ricalcolarli se dimensione e data non sono cambiate.
- [x] Test: canale pieno; reinvio dopo un'ora con orologio finto; file modificato ricalcolato subito. Test da amministratore esistenti verdi. Commit.

## Compito 2: avvii automatici

**File:** creare `crates/tripwarden-win/src/autostart/{mod.rs,command.rs,registry.rs,tasks.rs,folders.rs}`.

**Fornisce:**

```rust
pub fn command_target(command: &str, env: &dyn Fn(&str) -> Option<String>, exists: &dyn Fn(&str) -> bool) -> Option<WinPath>;
pub fn parse_task(name: &str, xml: &str) -> Vec<AutostartEntry>;
pub fn diff(before: &[AutostartEntry], after: &[AutostartEntry]) -> Vec<(Change, AutostartEntry)>;
pub fn inventory() -> Inventory;                     // entries, plus the sources that could not be read
```

- [x] Test di `command_target`: virgolette; senza virgolette con spazi, scegliendo come Windows il primo percorso esistente; variabili `%...%`; nome senza cartella cercato in `System32` e `Windows`; prefissi `\??\` e `\SystemRoot\`; comando vuoto o relativo dà `None`.
- [x] Test di `parse_task`: UTF-16 con BOM, più azioni, argomenti, azione COM (voce con comando `COM {guid}` e file `None`), XML non valido senza `panic`.
- [x] Test di `diff`: ordine irrilevante, comando cambiato, doppioni.
- [x] Inventario: `Run` e `RunOnce` di `HKLM` (64 e 32 bit) e di ogni utente caricato in `HKU`; `Shell` e `Userinit` di Winlogon; cartelle di avvio comuni e di ogni utente, con la destinazione dei collegamenti; attività in `System32\Tasks`; servizi con avvio automatico, compreso `ServiceDll`; sottoscrizioni WMI permanenti.
- [x] Comando `tripwarden autostarts`: elenca le voci. Sul PC di sviluppo si confronta solo il **numero** per tipo con `Get-ScheduledTask`, `Win32_Service` e WMI. Commit.

## Compito 3: Defender e registri eventi

**File:** creare `crates/tripwarden-win/src/{event_log.rs,defender.rs,powershell.rs}`.

**Fornisce:**

```rust
pub struct LogRecord { pub id: u32, pub record: u64, pub at: Timestamp, pub pid: u32, pub fields: Vec<(String, String)> }
pub fn parse_record(xml: &str) -> Option<LogRecord>;
impl LogSubscription { pub fn start(channel: &str, ids: &[u32], since: Option<Timestamp>, on_record: impl FnMut(LogRecord) + Send + 'static) -> Result<Self, LogReadError>; }
pub fn exclusions() -> Result<Vec<(ExclusionKind, String)>, LogReadError>;   // also those set by policy
pub fn defender_state() -> Option<(bool, Option<bool>)>;                      // enabled, replaced by another antivirus
pub fn detection(record: &LogRecord) -> Option<(String, EventKind)>;          // detection id, event
```

- [x] Un solo `DefenderDetection` per `Detection ID`, dagli eventi 1116 e 1117. `Path` può contenere più voci (`file:_…;process:_…`): si usa il primo file; se c'è solo una riga di comando o AMSI, `target` è `None`.
- [x] All'avvio si rileggono i rilevamenti degli ultimi 30 giorni con la loro ora.
- [x] 5001 e 5007 servono solo da segnale: si rileggono stato ed esclusioni e si confrontano. Lo stato si legge dal Centro sicurezza di Windows.
- [x] `ScriptBlock` da 4104: parti riunite per `ScriptBlockId`, al massimo 64 KB poi `truncated`, parti mancanti consegnate dopo 5 s con `truncated`. Il registro di PowerShell 7 può non esistere: non è un errore. Il testo non viene mai scritto altrove.
- [x] 7045 e 5861 fanno rileggere servizi e WMI.
- [x] Test con XML inventati per ogni evento, compresi campi mancanti e testo ostile. Test da amministratore: le iscrizioni si aprono e si chiudono senza residui. Commit.

## Compito 4: sorveglianza e sospetti

**File:** creare `crates/tripwarden-win/src/{watch.rs,suspects.rs}`; completare `collector.rs`.

- [ ] `watch.rs`: notifiche per chiavi del registro (sottoalbero compreso) e cartelle, riunite in 500 ms. Dopo ogni notifica si rilegge **solo** quella fonte. La notifica si riattiva prima della rilettura, così nulla si perde nel mezzo.
- [ ] Test con una chiave `HKCU\Software\TripwardenTest\<casuale>` e una cartella temporanea, rimosse alla fine: aggiunta, modifica, rimozione, 200 modifiche rapide.
- [ ] `suspects(change, processes, at) -> Vec<ProcessKey>`, pura: prima i processi avviati negli ultimi 10 minuti la cui riga di comando contiene il valore, il nome o il file della modifica; se non ce ne sono, quelli avviati negli ultimi 30 s fuori da `Windows`; se sono più di 5, nessuno. Test per ogni caso.
- [ ] Alla partenza tutto ciò che esiste è `Present`; con un inventario precedente fornito da chi chiama, le differenze sono `Added` o `Removed` senza sospetti.
- [ ] I fatti sul file si inviano sempre per i file degli avvii automatici.
- [ ] Accessi di nuovi utenti: si ricontrolla `HKU` quando cambia.
- [ ] Aggiungere all'inventario le chiavi `Policies\Explorer\Run`, di sistema e di ogni utente.
- [ ] `record` registra tutte le fonti e alla fine stampa gli eventi per tipo e lo stato di ogni fonte. Commit.

## Compito 5: misura e revisione

- [ ] Ripetere `bench idle` per 30 minuti e `bench build`, confrontare con [le misure precedenti](../bench.md). Limiti: 1% di un core, 60 MB, 2%.
- [ ] Spiegare i picchi: con 40-50 avvii al secondo il consumo è variato dallo 0,7% all'11% di un core, sia prima sia dopo il Compito 1 (4 prove da 15 s). Misurare separatamente il calcolo dei fatti sui file, primo sospettato, e se serve limitarne il ritmo.
- [ ] Un revisore che non ha scritto il codice controlla l'intero ramo; correggere.
- [ ] CI verde su entrambi i sistemi. Archiviare il piano.

Il piano successivo comprende servizio, `Controlla ora`, quarantena e collegamento con le parti del Mac.
