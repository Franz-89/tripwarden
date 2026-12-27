# Terzo giro di lavoro per il secondo agente

Per l'agente Claude sul Mac. Tutte le parti precedenti sono unite e provate su Windows: 657 test riusciti.

**Obiettivo:** il cuore del servizio, cioè la logica che unisce regole, archivio, azioni e messaggi. Il primo agente lo collega a Windows.

**Limite:** qui si scrive e si prova solo sul Mac. Valgono confini, modo di lavorare e consegna di [second-agent.md](second-agent.md).

## Prima di iniziare

- Leggi il [piano del servizio](../plans/service-plan.md), le sezioni 5, 8 e 9 del [progetto](../superpowers/specs/2026-12-27-tripwarden-design.md) e la documentazione di `tripwarden-store`, `tripwarden-actions` e `tripwarden-protocol`.
- **Ramo di partenza:** `initial-development`. **Rami tuoi:** `service-…`, una PR per passo. Non unire le PR.
- **Puoi creare** `crates/tripwarden-service` e il suo piano, e modificare `tripwarden-store` e `tripwarden-protocol` dove è indicato qui. **Non toccare** `tripwarden-core`, `tripwarden-win`, `tripwarden`, `xtask`, i workflow, `docs/rules.md`.

## I. Cuore del servizio: `tripwarden-service`

Una struttura `Core` usata da **un solo thread**, senza orologio, thread, rete né file propri oltre all'archivio. L'ora arriva da chi chiama. Ciò che il servizio deve fare fuori esce come elenco di richieste.

```rust
impl Core {
    pub fn open(config: CoreConfig, now: Timestamp) -> Result<(Core, Vec<Output>), OpenError>;
    pub fn observe(&mut self, event: &Event, now: Timestamp) -> Vec<Output>;
    pub fn analyzed(&mut self, analysis: FileAnalysis, now: Timestamp) -> Vec<Output>;
    pub fn part_failed(&mut self, part: Part, failed: bool) -> Vec<Output>;
    pub fn lost(&mut self, events: u64) -> Vec<Output>;
    pub fn tick(&mut self, now: Timestamp) -> Vec<Output>;
    pub fn handle(&mut self, request: &Request, caller: Caller, system: &mut impl System,
                  now: Timestamp) -> (Response, Vec<Output>);
}
pub enum Output {
    News(News),
    /// Show a notification: new, or raised to a higher level. Never for `Info`.
    Notify { finding: u64, level: Level },
    Analyze { path: WinPath },
    StartCheck, StopCheck,
    SettingsChanged(Settings),
    StopProtection,
}
```

Le firme si possono migliorare se resta vero ciò che segue; spiegare il motivo nella PR.

**Decisioni prese**
- **Partenza:** ignorati, ultimo `id` e inventario dall'archivio. Gli avvii automatici e le esclusioni che il raccoglitore dichiara già presenti si confrontano con l'inventario: ciò che manca lì è stato aggiunto a servizio spento e diventa `Added`. Alla prima installazione non esiste inventario, quindi resta "presente".
- **Segnalazioni:** ogni versione restituita dal motore si salva; `supersedes` chiude le vecchie. La stessa segnalazione con lo stesso contenuto non crea una revisione né una notizia. Dopo un riavvio, una segnalazione uguale a una già ignorata, risolta o aperta (stesse regole e stessi soggetti) non viene notificata di nuovo.
- **Notifiche:** mai più di una ogni 60 secondi per lo stesso livello; quelle trattenute si riassumono nella successiva. `High` non è mai trattenuta da una `Review`.
- **Analisi dei file:** `Analyze` solo per i file di una segnalazione con almeno un indizio medio, mai per firma `Microsoft`, percorsi `lossy` o di rete, una volta per impronta. Al massimo 100 in attesa.
- **Richieste:** `authorize` anche qui, per prima cosa. `RunActions` controlla revisione, stato aperto e `observe_only`, che è **attivo** alla prima installazione. L'esito di ogni passo va nell'archivio prima di rispondere.
- **Stato dopo le azioni:** risolta solo se tutte le azioni proposte sono riuscite o non servono più. Altrimenti resta aperta.
- **Quarantena:** l'elenco si ricava dalla cronologia. Il percorso del contenitore è nei dati per annullare, che il cuore non interpreta. Se per elencare, ripristinare o eliminare manca qualcosa a `System`, proporre l'aggiunta nella PR: `tripwarden-actions` si può modificare solo per questo.
- **Impostazioni:** conservate in `tripwarden-store`, con un tipo nuovo di riga compatibile con i file esistenti.
- **Archivio pieno o guasto:** la protezione continua. Lo stato lo dice, le azioni vengono rifiutate, le notifiche restano.
- **Interruzione:** alla partenza i passi rimasti a metà compaiono nella cronologia. Nulla si ripete da solo.
- **Perdite:** un numero maggiore di zero compare nello stato e resta fino alla lettura completa successiva.

**Casi obbligatori:** ogni richiesta con entrambi i ruoli; revisione vecchia; azione durante un aggiornamento della segnalazione; riavvio in ogni punto con un archivio reale; archivio pieno in ogni punto; raffica di 100.000 eventi con memoria limitata; ora che torna indietro di un giorno o salta avanti di un mese; tutti gli scenari di `scenarios/` attraverso `Core`, con lo stesso esito del motore da solo.

**Da misurare:** eventi al secondo con l'archivio reale (obiettivo 20.000 in release) e memoria con 2.000 segnalazioni (obiettivo 40 MB).

## J. Motivo della chiusura: `tripwarden-protocol`

Il servizio può chiudere una connessione senza dire perché. Aggiungere un messaggio finale `Closing(reason)`, con motivo tra: troppe connessioni, troppe notizie in attesa, arresto del servizio. Il lettore che non lo riceve si comporta come oggi. PR separata.

## Che cosa verifica dopo il primo agente su Windows

Compilazione e test, il cuore collegato al raccoglitore reale, le azioni reali in macchina virtuale, il consumo totale.
