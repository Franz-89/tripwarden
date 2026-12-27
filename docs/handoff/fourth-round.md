# Quarto giro di lavoro per il secondo agente

Per l'agente Claude sul Mac. Il terzo giro è unito e provato su Windows: 806 test riusciti; nell'uso normale 403.000 eventi al secondo, 38,4 MB nel caso peggiore. Ottimo lavoro.

**Limite:** qui si scrive e si prova solo sul Mac. Valgono confini, modo di lavorare e consegna di [second-agent.md](second-agent.md).

## Prima di iniziare

- **Ramo di partenza:** `initial-development` aggiornato. Una PR per passo, nell'ordine K, L, M. Non unire le PR.
- **Puoi modificare** `tripwarden-service`, `tripwarden-store`, `tripwarden-intel`, `tripwarden-protocol` e, solo per il punto K4, `tripwarden-rules`. **Non toccare** `tripwarden-core`, `tripwarden-win`, `tripwarden`, `tripwarden-scan`, `xtask`, i workflow. Il primo agente sta collegando il servizio in `tripwarden` e `tripwarden-win`.
- Ogni correzione parte da un test che fallisce sul codice attuale. Se un punto è sbagliato, non cambiare il codice e spiega perché nella PR.

## K. Correzioni di `tripwarden-service`

Trovate da una revisione indipendente; la prima è verificata anche dal primo agente sul codice.

1. **Grave: una minaccia nuova resta silenziosa dopo un riavvio.** `findings.rs`, `judge`, parte successiva a "After a restart": le segnalazioni precedenti si confrontano per regola e soggetto, mai per ora degli indizi.
   - Con un soggetto che resta uguale tra un avvio e l'altro (file indicato solo dal percorso, nome di minaccia di Defender) una segnalazione chiusa in passato fa nascere già `Resolved` quella nuova, senza notifica.
   - Un malware nuovo nello stesso percorso di uno già in quarantena resta aperto, ma eredita `told` e non viene notificato.
   - Una precedente aperta può essere sostituita mentre lo stato arriva da un'altra già chiusa.
   - Atteso: stato e notifica si ereditano solo se gli indizi sono gli stessi fatti, non fatti nuovi sullo stesso soggetto. Gli eventi "già presente" all'avvio non sono nuovi. Una sola precedente aperta basta a tenere aperta la nuova.
2. **Medio: file importante escluso dall'analisi.** `analysis.rs`, `enqueue`: a parità di livello esce l'ultimo arrivato. Con 100 programmi non firmati qualsiasi, il campione vero viene scartato e richiesto solo se la sua segnalazione cambia. Atteso: chi è stato scartato viene richiesto quando si libera posto, con memoria limitata, e a parità di livello passano prima i programmi in un avvio automatico.
3. **Medio: archivio riempito di proposito.** Circa 2.000 programmi non firmati diversi riempiono l'archivio di segnalazioni `Review` aperte. Una `High` successiva resta solo in memoria: niente azioni, persa al riavvio. Atteso: per una `High` c'è sempre posto, per esempio con posti riservati o chiudendo le `Review` più vecchie con uno stato che dica il motivo. Nessuna sparisce senza traccia per l'utente.
4. **Medio, da confermare: segnalazione troppo grande.** 100 indizi con comandi lunghi pieni di caratteri di controllo possono superare 8 MiB in JSON: non si salva, lo stato non lo dice, la risposta non entra in un messaggio. Atteso: un limite in byte alla segnalazione, applicato dove nasce, che conservi gli indizi più pesanti e i più recenti.
5. **Basso:** l'orologio corretto all'indietro nasconde un avvio automatico aggiunto di nuovo dopo la chiusura (`latest > before.latest`).
6. **Basso:** dopo 100 percorsi dello stesso contenuto le altre copie non ricevono il risultato, neanche quella in un avvio automatico.
7. **Basso:** `archive.rs`, uscita da `unsaved`: resta in `Findings::known` una segnalazione mai salvata; con l'archivio pieno ogni salvataggio successivo si ferma lì. Una versione vecchia può tornare in vista.

## L. Aggiornamento delle regole YARA: `tripwarden-intel`

Un modulo nuovo, con lo stesso stile di `update.rs`, per il pacchetto `core` di YARA Forge:
`https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip`

```rust
/// Fetches a public address. Redirects are followed only to `ALLOWED_HOSTS`.
pub trait Fetch {
    fn fetch(&mut self, url: &str, out: &mut dyn Write) -> Result<(), DownloadError>;
}
/// Compiles the text into `target`, a new file, and says how many rules it holds.
pub trait Compile {
    fn compile(&mut self, rules: &str, target: &Path) -> Result<Compiled, CompileError>;
}
```

- `Fetch` e `Compile` li realizza il primo agente: WinHTTP e `tripwarden-scan --compile -`. Le firme si possono migliorare spiegando il motivo.
- Dopo un reindirizzamento GitHub risponde da `release-assets.githubusercontent.com` o `objects.githubusercontent.com`: la costante `ALLOWED_HOSTS` sta qui.
- **Il testo delle regole non va mai scritto sul disco**, nemmeno in un file temporaneo: Defender lo scambia per malware ([misura](../bench.md)). Lo zip compresso può stare sul disco o in memoria.
- Dallo zip si legge solo `packages/core/yara-rules-core.yar` (oggi 7,4 MiB). Limiti: 32 MiB compresso, 128 MiB estratto, contati mentre si legge. Nessun percorso dello zip viene usato per scrivere. Verifica del CRC.
- Il file valido non viene mai sostituito da uno vuoto, troncato, illeggibile, con meno di 1.000 regole o con meno della metà delle precedenti. Sostituzione atomica; ripresa dopo un'interruzione in ogni punto.
- Al massimo un controllo al giorno, anche dopo riavvii e con l'orologio che salta. Un errore di rete non fa ritentare di continuo.
- Accanto alle regole si salvano data, numero e impronta del pacchetto. Se il pacchetto è uguale non si ricompila.

## M. Chiudere una segnalazione vista

Oggi una segnalazione che non propone azioni si chiude solo con `RunActions` vuoto, rifiutato in "solo osservazione". Aggiungi una richiesta `Dismiss { finding, revision }` in `tripwarden-protocol` e in `Core::handle`:

- solo amministratore, permessa anche in "solo osservazione": non cambia nulla sul PC;
- chiude la segnalazione alla revisione vista; indizi nuovi la riaprono e la notificano, come per `Resolved`;
- vale anche per una segnalazione che propone azioni: resta scritto che è stata chiusa senza eseguirle;
- nuova versione del protocollo, perché servizio e interfaccia si aggiornano insieme. Nota: `tripwarden-win` confronta `Request` solo tramite `needs_administrator`; verifica con `cargo check --target x86_64-pc-windows-msvc` che compili.

## Consegna

Come i giri precedenti: descrizione con contesto, prove eseguite sul Mac, che cosa va verificato su Windows e che cosa resta aperto. Ripeti le misure del terzo giro dopo K e riporta le differenze.
