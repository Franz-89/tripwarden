# Settimo giro: `tripwarden-view`, lo stato dell'interfaccia

Per l'agente sul Mac. Prima il punto K5 e la sezione M del [sesto giro](sixth-round.md), in una richiesta. Poi questo, in un ramo e una richiesta nuovi. Progetto: [interfaccia](../superpowers/specs/2026-12-29-tripwarden-ui-design.md).

**Obiettivo:** un crate portabile che decide tutto ciò che la finestra e l'icona mostrano e chiedono. La parte Windows disegna soltanto. Niente thread, orologio, file o rete: l'ora arriva con gli ingressi.

## Contratto

```rust
pub struct Model { /* privato */ }

impl Model {
    /// `kind`: l'icona avvisa e legge poco, la finestra legge gli elenchi.
    pub fn new(kind: Kind, context: Context) -> Self;
    pub fn apply(&mut self, now: Timestamp, input: Input) -> Vec<Effect>;
    pub fn status(&self) -> StatusView;
    pub fn findings(&self) -> FindingsView;
    pub fn history(&self) -> ListView<RunView>;
    pub fn quarantine(&self) -> ListView<ItemView>;
    pub fn ignored(&self) -> ListView<IgnoredView>;
    pub fn settings(&self) -> SettingsView;
}

pub enum Kind { Tray, Window }

pub enum Input {
    Connected,
    /// Fermo, nome della pipe preso da altri, versione diversa, connessione caduta.
    Lost(Lost),
    Answer { ticket: u64, answer: Result<Response, Failed> },
    News(News),
    User(UserAct), // apri o chiudi una scheda, cambia elenco, controlla ora, ferma, carica altro, decidi
    /// L'ora chiesta con `Effect::WakeAt` è arrivata.
    Woken,
}

pub enum Effect {
    Connect,
    Send { ticket: u64, request: Request },
    WakeAt(Timestamp),
    Alert(Alert),        // solo `Kind::Tray`
    Decide(Decision),    // solo numeri e scelte fisse: diventa la riga di comando di `--decide`
    Redraw,
}
```

I nomi dei campi delle viste sono tuoi; i vincoli no:

- **Testo già pulito e nella lingua scelta** in ogni `String`. Rendere pubblica la pulizia di `tripwarden-explain`; nessun testo grezzo del protocollo arriva alla finestra. Un test lo prova con caratteri di controllo, invisibili e che invertono il testo in **ogni** campo.
- `StatusView`: tono (bene, attenzione, male, spento), titolo, righe di spiegazione (parti ferme, eventi persi, sola osservazione), stato di `Controlla ora` (pronto, in corso con avanzamento, di un altro, aspetta N secondi, non disponibile e perché).
- `FindingsView`: alte e da controllare aperte, le informative in un gruppo con il numero, le chiuse a parte. Ogni scheda: id, versione, livello, titolo, quando, riassunto, dettagli se aperta, pulsanti con testo e, se spenti, il motivo.
- Una scheda aperta resta aperta quando la segnalazione cambia; l'ordine non salta sotto il mouse: una novità non sposta le schede già mostrate, un nuovo rischio alto va in cima.
- **Nessuna richiesta inutile:** le novità aggiornano ciò che c'è; i dettagli si leggono solo per una scheda aperta o per un avviso; gli elenchi a pagine, al massimo una richiesta in volo per elenco. Il servizio concede 20 richieste al secondo e scollega chi ha più di 64 novità non lette.
- **Riconnessione** con attese da 1 a 30 s, poi tutto riletto, perché le novità non si ripetono.
- **Avvisi** come nella sezione 6 del progetto. Il testo viene da `explain`.
- Memoria limitata: al massimo 500 segnalazioni e 500 righe per elenco; il resto con "carica altro".

**La finestra esiste già** con dati inventati: `cargo run -p tripwarden-ui --example demo` (solo Windows). Ciò che le serve è in `crates/tripwarden-ui/src/view.rs`, le azioni dell'utente in `driver.rs`: fai combaciare i tipi, così la parte Windows li sostituisce con i tuoi. Le frasi di esempio in `examples/samples/` danno il tono.

- Livello medio: "Da controllare", come in `explain`.
- Annullare un'azione fatta si chiama **"Riporta com'era"**, mai "Annulla", che si legge come "chiudi".
- In sola osservazione si spengono solo i pulsanti che toccano il PC, con il motivo una volta per scheda. "Ignora" e "Dettagli" restano.
- Ogni pulsante ha un numero fisso, che non dipende dalla posizione.

## Le frasi di una decisione

```rust
/// Che cosa mostra `--decide` prima della conferma, dalla segnalazione appena riletta.
pub fn confirmation(decision: &Decision, fresh: &Fresh, language: Language) -> Confirmation;
/// Che cosa è successo, dalla risposta.
pub fn outcome(decision: &Decision, answer: &Result<Response, Failed>, language: Language) -> Outcome;
impl Decision { pub fn to_args(&self) -> Vec<String>; pub fn from_args(args: &[String]) -> Option<Self>; }
```

- Decisioni: azioni, archivia, ignora, togli da ignorati, annulla, ripristina, elimina, cambia impostazione.
- I percorsi nella conferma sono **interi e veri**, puliti ma mai accorciati né con il nome utente nascosto: con quelli si decide.
- Spazi ripetuti, iniziali e finali di un percorso si devono vedere: `fattura.pdf      .exe` è un trucco comune. Dillo con le parole, oltre che con il testo.
- `from_args` accetta solo ciò che `to_args` produce: numeri e parole fisse. Tutto il resto è `None`.
- Se la versione è cambiata rispetto a quella vista, la conferma lo dice per prima cosa.
- Riusare `action_lines` e simili di `crates/tripwarden/src/commands.rs`, spostandoli, senza cambiare ciò che stampa il terminale.

## Lingue

Italiano e inglese come in `tripwarden-explain`, con lo stesso formato dei testi. Frasi brevi, parole comuni: chi legge non è un tecnico.

## Tre punti dalla revisione della richiesta 51

Poco gravi, in un commit a parte della stessa richiesta o di una sua.

1. **Avviso su un programma proxy saltato** (`tripwarden-service/src/actions.rs:234-247`): `still_holds` guarda la versione salvata, poi si accetta quella che aspettava; `Runs::read` non confronta `proxy_programs`. Se la versione nuova aggiunge l'avviso sul programma scelto senza un indizio nuovo, l'azione parte senza che sia stato letto. Ricontrollare dopo `accept_held`, o confrontare anche quelli.
2. **Chiunque può far uscire le 32 versioni ricordate:** `Request::Finding` è di tutti. Ricordare solo quelle lette da un amministratore, che è chi decide.
3. **La quarantena sparisce con una sola lettura "non c'è"** (`tripwarden-rules/src/engine.rs`, `may_be_there`): un malware che rinomina il suo file per un attimo e lo rimette non ha più l'offerta finché qualcosa non rilegge quel percorso. Finché il suo programma gira, chiedere una seconda lettura dopo un po' prima di toglierla, o rimetterla appena il file ricompare.

## Consegna

Prove con risposte e novità inventate, compresi: servizio che manca, che torna, raffica di novità, segnalazione che cambia mentre è aperta, risposta a una domanda ormai superata. Le prove devono passare su macOS e Windows. Unisce l'agente su Windows.
