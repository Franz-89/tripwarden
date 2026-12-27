# Tripwarden: piano della base comune

> **Per chi esegue:** usare superpowers:subagent-driven-development o superpowers:executing-plans, un compito alla volta. I passi usano `- [ ]`.

**Obiettivo:** dimostrare che la raccolta degli eventi è abbastanza leggera, poi fissare i tipi condivisi che permettono all'agente sul Mac di lavorare da solo.

**Architettura:** prima un prototipo Windows (`tripwarden-win`, comando `record`) con misure ripetibili. Solo se i limiti sono rispettati si congelano i tipi in `tripwarden-core` e si costruisce `tripwarden-replay`, che riesegue eventi registrati su qualsiasi sistema.

**Tecnologie:** Rust 1.100 (edizione 2024), `ferrisetw` 1.2, `windows-sys` 0.101, `serde` e `serde_json` 1, cargo-nextest, GitHub Actions.

**Progetto:** [documento approvato](../../superpowers/specs/2026-12-27-tripwarden-design.md)

## Vincoli globali

- Licenza `MIT OR Apache-2.0`; dipendenze poche, mantenute, con licenza compatibile.
- Codice, commenti, messaggi e commit in inglese; documenti in italiano.
- A riposo: meno dell'1% di un core logico e meno di 100 MB di memoria privata, servizio e icona insieme.
- Una compilazione Rust completa rallenta al massimo del 2%.
- I crate comuni non chiamano Windows, non presumono il separatore di percorso e non leggono l'orologio.
- Nessun `panic` su dati esterni, nessun evento perso in silenzio, un dato mancante è `None` e significa "sconosciuto".
- Repository pubblico: nessun dato personale, percorso reale o evento registrato da un PC vero.
- Commit sul ramo `initial-development`, dopo `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` e i test.

## Attenzione particolare

- Processo che termina prima di essere letto: evento conservato, campi mancanti a `None`. (Compito 1)
- PID riutilizzato: due processi restano distinti grazie all'ora di avvio. (Compito 3)
- Registratore chiuso male: la sessione ETW rimasta aperta viene chiusa al riavvio, senza toccare quelle di altri programmi. (Compito 1)
- Riga corrotta o versione futura in un file di eventi: errore con numero di riga, mai righe saltate di nascosto. (Compito 4)
- Percorso con caratteri non validi: segnalato come alterato, così nessuna azione lo userà. (Compito 3)

## Compito 1: raccolta dei processi

**File:** creare `Cargo.toml`, `rust-toolchain.toml`, `.config/nextest.toml`, `crates/tripwarden-win/{Cargo.toml,src/lib.rs,src/process_trace.rs,src/file_facts.rs}`, `crates/tripwarden/{Cargo.toml,src/main.rs}`, `crates/tripwarden-win/tests/process_trace.rs`.

**Fornisce:**

```rust
pub struct RawProcess { pub pid: u32, pub parent_pid: u32, pub time_ms: i64, pub image: Option<String>, pub command_line: Option<String> }
pub enum RawEvent { Started(RawProcess), Ended { pid: u32, time_ms: i64 } }
pub struct TraceStats { pub received: u64, pub lost: u64 }
impl ProcessTrace {
    pub fn start(session: &str, on_event: impl FnMut(RawEvent) + Send + 'static) -> Result<Self, TraceError>;
    pub fn stats(&self) -> Result<TraceStats, TraceError>;
    pub fn stop(self) -> Result<TraceStats, TraceError>;
}
pub struct RawFileFacts { pub sha256: Option<[u8; 32]>, pub signed: Option<bool>, pub signer: Option<String>, pub from_internet: Option<bool>, pub hidden: Option<bool> }
pub fn file_facts(path: &std::path::Path) -> RawFileFacts;
```

- [x] Workspace con `members = ["crates/*"]`; i crate Windows sono vuoti sugli altri sistemi grazie a `#![cfg(windows)]` e a dipendenze per piattaforma.
- [x] Test `facts_of_missing_file_are_unknown`: tutti i campi `None`. Test `facts_of_system_binary`: `C:\Windows\System32\notepad.exe` ha `signed == Some(true)`, che copre le firme nei cataloghi di Windows.
- [x] Implementare `file_facts` con `WinVerifyTrust` (file e catalogo, senza interfaccia e senza controlli in rete), `Zone.Identifier` per la provenienza.
- [x] Test `#[ignore]`, da amministratore: `sees_short_lived_process` avvia 50 volte `cmd /c exit <n>` e pretende 50 `Started`, con riga di comando in almeno 49, e 0 eventi persi.
- [x] Test `#[ignore]`, da amministratore: `restarts_after_a_leaked_session` avvia due volte la stessa sessione senza `stop` e la seconda funziona.
- [x] Implementare `ProcessTrace` con `ferrisetw` (`KernelTrace`, `PROCESS_PROVIDER`), nome di sessione proprio e `ControlTraceW` per gli eventi persi. Le firme si calcolano in un thread a bassa priorità, una volta per file finché dimensione e data non cambiano.
- [x] Comando `tripwarden record --seconds <n> --out <file> [--facts]`: scrive righe JSON provvisorie e alla fine stampa ricevuti, persi, tempo di CPU e memoria privata del processo. Senza privilegi termina con codice 2 e un messaggio chiaro.
- [x] Verifica: test normali verdi; test `#[ignore]` verdi da amministratore. Commit.
- Aggiunto rispetto al piano: una seconda fonte ETW per il percorso dei programmi brevi (`join.rs`, `device_path.rs`), `parent_pid` facoltativo, contatore `undecoded`, opzione `record --until-stdin-closes`.

## Compito 2: misure e decisione

**File:** creare `xtask/{Cargo.toml,src/main.rs}`, `.cargo/config.toml`, `docs/bench.md`.

- [x] `cargo xtask bench idle --minutes 30`: avvia `record --facts` e riporta CPU media in percentuale di un core logico e memoria privata massima.
- [x] `cargo xtask bench build --project <cartella> --runs 5`: compilazioni pulite in una cartella `target` temporanea, alternate con e senza raccolta, mediane e differenza percentuale. Non tocca la cartella `target` del progetto.
- [x] Verificare Defender su richiesta: `MpCmdRun.exe -Scan -ScanType 3 -File <file> -DisableRemediation` su un EICAR composto al momento in una cartella temporanea. Annotare codice di uscita, durata ed effetto delle esclusioni.
- [x] Eseguire le misure e scrivere i risultati in `docs/bench.md`, senza nomi di file o programmi del PC.
- [x] **Decisione:** CPU a riposo sotto l'1%, memoria sotto 60 MB (il resto serve a servizio e icona), compilazione entro il 2%, nessun evento perso. Se un limite non è rispettato, fermarsi e parlarne con l'utente. Commit.
- Esito: tutti i limiti rispettati, si prosegue.

## Compito 3: tipi condivisi

**File:** creare `crates/tripwarden-core/{Cargo.toml,src/lib.rs,src/event.rs,src/file.rs,src/finding.rs,src/action.rs}`, test nei moduli.

**Fornisce** (tutti `Clone`, `Debug`, `PartialEq`, `Serialize`, `Deserialize`):

```rust
pub struct Timestamp(pub i64);                       // milliseconds since 1970, UTC
pub struct ProcessKey { pub pid: u32, pub started: Timestamp }
pub struct WinPath { pub text: String, pub lossy: bool }
pub struct Sha256(pub [u8; 32]);                     // hex in JSON
pub struct Event { pub at: Timestamp, pub kind: EventKind }
pub enum Change { Added, Removed, Present }          // Present: found by an inventory
pub enum EventKind {
    ProcessStarted { process: ProcessKey, parent: Option<ProcessKey>, image: Option<WinPath>, command_line: Option<String> },
    ProcessEnded { process: ProcessKey },
    ScriptBlock { process: Option<ProcessKey>, text: String, truncated: bool },
    DefenderDetection { threat: String, target: Option<String> },
    DefenderState { enabled: bool, replaced_by_other: Option<bool>, suspects: Vec<ProcessKey> },
    DefenderExclusion { change: Change, kind: ExclusionKind, value: String, suspects: Vec<ProcessKey> },
    Autostart { change: Change, entry: AutostartEntry, suspects: Vec<ProcessKey> },
    FileFacts { facts: FileFacts },
    FileAnalysis { analysis: FileAnalysis },
    EventsLost { count: u64 },
}
pub enum ExclusionKind { Path, Extension, Process }
pub enum AutostartKind { RunKey, StartupFolder, ScheduledTask, Service, WmiSubscription, Winlogon }
pub struct AutostartEntry { pub kind: AutostartKind, pub location: String, pub name: String, pub command: String, pub target: Option<WinPath> }
pub enum Signature { Microsoft, Trusted { signer: String }, Invalid, Unsigned }
pub struct FileFacts { pub path: WinPath, pub sha256: Option<Sha256>, pub signature: Option<Signature>, pub from_internet: Option<bool>, pub hidden: Option<bool> }
pub enum MalwareSource { Defender, HashList }
pub struct KnownMalware { pub name: Option<String>, pub source: MalwareSource }
pub enum AnalysisOutcome { Completed { yara: Vec<YaraMatch> }, NotAnalyzed { reason: String } }
pub struct YaraMatch { pub rule: String, pub weight: Weight }
pub struct FileAnalysis { pub sha256: Sha256, pub outcome: AnalysisOutcome, pub known: Option<KnownMalware> }
pub enum Weight { Weak, Medium, Strong }
pub enum Level { Info, Review, High }                // ordered
pub enum Subject { Process(ProcessKey), File(WinPath), Exclusion { kind: ExclusionKind, value: String }, Autostart(AutostartEntry), Defender }
pub struct Clue { pub rule: RuleId, pub weight: Weight, pub at: Timestamp, pub subject: Subject, pub detail: Option<String> }
pub struct Program { pub process: ProcessKey, pub parent: Option<ProcessKey>, pub image: Option<WinPath>, pub command_line: Option<String>, pub facts: Option<FileFacts> }
pub struct Finding { pub id: u64, pub level: Level, pub clues: Vec<Clue>, pub programs: Vec<Program>, pub actions: Vec<Action> }
pub enum Action { TerminateProcess(ProcessKey), Quarantine { path: WinPath, sha256: Sha256 }, RemoveAutostart(AutostartEntry), RemoveExclusion { kind: ExclusionKind, value: String }, EnableDefender }
pub enum IgnoreScope { File { path: WinPath, sha256: Sha256 }, Folder(WinPath) }
pub struct IgnoreEntry { pub rule: RuleId, pub scope: IgnoreScope }

pub trait HashLookup { fn lookup(&self, hash: &Sha256) -> Option<KnownMalware>; }
pub trait Engine { fn observe(&mut self, event: &Event) -> Vec<Finding>; }   // new or updated findings, same id when updated
```

`RuleId` ha una variante per riga della tabella nella sezione 7 del progetto, in JSON con trattini: `defender-weakened`, `defender-narrow-exclusion`, `known-malware`, `system-name-imitation`, `document-spawns-interpreter`, `autostart-hidden-interpreter`, `abused-windows-tool`, `autostart-unsigned`, `suspicious-powershell`, `yara-match`, `unsigned-unusual-folder`, `recurring-detection`.

- [x] Test: ogni variante di `EventKind` sopravvive a JSON e ritorno; un campo assente diventa `None`; `Level::Info < Review < High`; stesso PID con ora di avvio diversa dà `ProcessKey` diversi; `WinPath::from_wide` con un surrogato isolato ha `lossy == true`; `Sha256` rifiuta un esadecimale di lunghezza errata.
- [x] Implementare i tipi, con `WinPath::from_wide(&[u16])`, `file_name()`, `starts_with_folder(&str)` senza distinzione tra maiuscole e minuscole e con `\` su ogni sistema.
- [x] Correggere i tipi con quanto emerso dal compito 1 e convertire `record` a `Event`.
- [x] Verifica su Windows, poi `cargo check -p tripwarden-core --target aarch64-apple-darwin`. Commit.

## Compito 4: registrazione e riesecuzione

**File:** creare `crates/tripwarden-core/src/log.rs`, `crates/tripwarden-replay/{Cargo.toml,src/lib.rs,src/main.rs}`, `scenarios/<nome>/{events.jsonl,expected.json}`.

**Fornisce:**

```rust
pub const FORMAT_VERSION: u32 = 1;                   // first line: {"tripwarden_events":1}
pub fn write_header(out: &mut impl Write) -> io::Result<()>;
pub fn write_event(out: &mut impl Write, event: &Event) -> io::Result<()>;
pub fn read_events(input: impl BufRead) -> Result<impl Iterator<Item = Result<Event, LogError>>, LogError>;
pub struct Expected { pub max_level: Option<Level>, pub rules: Vec<RuleId> }   // max_level None: no finding at all
pub fn replay(engine: &mut dyn Engine, events: impl Iterator<Item = Result<Event, LogError>>) -> Result<Vec<Finding>, LogError>;
pub fn check(findings: &[Finding], expected: &Expected) -> Result<(), Mismatch>;
```

- [x] Test: versione 2 rifiutata con messaggio che cita le due versioni; riga corrotta segnalata con il suo numero; file vuoto rifiutato; `check` elenca regole mancanti e inattese.
- [x] Implementare lettura, scrittura, `replay` e il programma `tripwarden-replay <file>`, che per ora usa un motore senza regole e stampa il riepilogo degli eventi.
- [x] Scrivere a mano gli scenari della sezione 11: uno per ogni regola media o forte, i quattro aggiuntivi e i cinque che non devono dare notifiche. Utente `user`, domini `.invalid`, comandi inerti.
- [x] Test `every_scenario_is_readable`: ogni cartella ha i due file, eventi in ordine di tempo, e nessun testo contiene percorsi `C:\Users\` diversi da `C:\Users\user`.
- [x] Verifica che Defender non segnali la cartella `scenarios`. Commit.

## Compito 5: CI e consegna al Mac

**File:** creare `.github/workflows/{ci.yml,portable-macos.yml}`, `.githooks/pre-commit`, `docs/handoff/second-agent.md`; modificare `README.md`.

- [x] CI Windows: formato, clippy, nextest, build. CI macOS: solo i crate comuni, quando cambiano. Azioni e versioni come in `unhoard`.
- [x] `default-members` limitato ai crate comuni, così `cargo test` funziona sul Mac senza opzioni.
- [x] Documento per il secondo agente: cosa leggere, le parti A (`rules`), B (`intel`), C (`scan`) e D (`explain`, con la richiesta all'AI come ultimo passo), casi obbligatori presi dal progetto, confini, modo di lavorare, consegna. Deve bastare da solo, con il repository.
- [x] Un subagente che non conosce il progetto legge il documento e riferisce che cosa gli manca per iniziare; correggere.
- [x] Push, CI verde su entrambi i sistemi. Commit.
- [x] Spostare questo piano in `docs/plans/archivio/` e dare all'utente il messaggio da passare al Mac.
