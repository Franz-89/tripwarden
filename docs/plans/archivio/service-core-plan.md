# Parte I: piano del cuore del servizio

**Obiettivo:** `crates/tripwarden-service`. Una struttura `Core`, usata da un solo thread, che unisce regole, archivio, azioni e messaggi. Ciò che va fatto fuori esce come elenco di `Output`.

**Come è fatto:**

- `core`: apertura, eventi, parti guaste, perdite, `tick`.
- `archive`: l'archivio con i suoi guasti: ciò che non si è potuto salvare, riprove, riapertura.
- `findings`: salvataggio, stati, confronto con le segnalazioni degli avvii precedenti.
- `inventory`, `notify`, `analysis`: confronto dell'inventario, notifiche, coda dei file da analizzare.
- `requests`, `ignore`: risposte alle richieste, elementi ignorati, impostazioni.
- `actions`, `history`: esecuzione, annullamento, quarantena, cronologia.

**Dipendenze:** `tripwarden-core`, `-rules`, `-store`, `-actions`, `-protocol`. Nei test anche `tripwarden-replay`, `serde_json`, `tempfile`.

## Decisioni

**Interfaccia**
- `CoreConfig { dir, folders, separators }`. `OpenError` solo se la cartella `Windows` non è utilizzabile: un archivio guasto non impedisce la protezione.
- Aggiunte alle firme del documento, con il motivo:
  - `Notify` ha anche `more: u32`, quante notifiche trattenute riassume.
  - `inventory_read()`: il raccoglitore ha dichiarato tutto ciò che esiste. Senza, un arresto durante la prima lettura lascerebbe un inventario parziale e al riavvio tutto il resto sembrerebbe aggiunto.
  - `check(CheckProgress)`: avanzamento, fine o interruzione di `Controlla ora`. Senza, lo stato non saprebbe quando finisce.
  - `inventory()`: l'inventario da dare al raccoglitore come situazione precedente, così riconosce anche ciò che è stato tolto a servizio spento.
  - `take_problems()`: i problemi trovati e riparati nell'archivio, per il registro. `close()`: ultimo salvataggio.
- Si chiama `tick` circa una volta al secondo.

**Partenza**
- `first_id` è l'ultimo `id` dell'archivio più uno.
- `Present` diventa `Added` solo se all'apertura esisteva un inventario, e vale per tutta l'esecuzione: gli avvii automatici di un utente arrivano quando accede, anche molto dopo la prima lettura. Alla prima installazione resta `Present` per tutta l'esecuzione.
- Dall'inventario si toglie solo ciò che arriva come `Removed`, mai ciò che non è stato visto: un utente che non ha ancora effettuato l'accesso non ha tolto nulla.
- Confronto: tipo, posizione, nome e comando, senza maiuscole e minuscole. Il percorso del file non conta, perché può essere calcolato in modo diverso.
- L'inventario si salva da `tick`, solo se è cambiato, al massimo ogni 10 secondi, e la prima volta solo dopo `inventory_read()`. Limite di 10.000 voci per tipo.

**Misure**, su un Mac con l'archivio reale, in release:
- Uso ordinario, un programma sospetto su 1.000: 540.000 eventi al secondo; uno su 20: 200.000. Obiettivo 20.000.
- Una sola segnalazione che cambia a ogni programma avviato: 5.300 eventi al secondo, sotto l'obiettivo. Ogni versione ha fino a 100 indizi e si salva intera: il tempo va nel riconoscere i contenuti uguali, nel salvataggio e nelle conferme del disco.
- Memoria con 2.000 segnalazioni: 8,3 MB; al massimo 39 MB in una raffica che riempie l'archivio. Obiettivo 40 MB.

**Segnalazioni**
- Ogni versione nuova si salva. Si riconosce lo stesso contenuto da un'impronta in memoria.
- **Uguale a una precedente:** insieme delle coppie regola e soggetto; per `Defender` anche il dettaglio, perché il soggetto è sempre lo stesso. Dopo un riavvio la segnalazione si ricompone un indizio alla volta: basta quindi che le coppie siano tutte contenute in una precedente, con livello non superiore, per non notificarla.
- Eccezione: se la precedente era risolta e un indizio nuovo dice `Added` con un'ora successiva alla chiusura, è tornata davvero e si notifica.
- Se la nuova contiene tutte le coppie di una precedente ancora aperta, la sostituisce (`supersedes`): altrimenti a ogni riavvio nascerebbe un doppione. Chi ne sostituisce una aperta ne eredita il livello già notificato.
- **Resta chiusa:** una segnalazione risolta o ignorata, o uguale a una di queste, resta tale se la versione nuova non ha coppie nuove e non propone più nulla da fare. Per esempio, dopo la chiusura di un processo il motore la aggiorna togliendo l'azione. Altrimenti torna aperta e si notifica di nuovo, tranne quando era ignorata e non ha coppie nuove.
- **Archivio pieno di segnalazioni aperte:** si risolvono le più vecchie di livello `Info`, che non propongono nulla e nessuno può chiudere. Altrimenti in poche settimane occuperebbero tutti i 2.000 posti.
- Le segnalazioni sostituite producono anch'esse una notizia.

**Notizie e stato**
- Lo stato si comunica solo se è cambiato: subito dopo una richiesta, una parte guasta o un controllo; da `tick` quando cambia per gli eventi, così una raffica non raddoppia le notizie.
- `protecting` è falso dopo `StopProtection` o se il raccoglitore è guasto.
- **Perdite:** si sommano quelle di `lost` e di `EventsLost`. La fine di un `Controlla ora` completo toglie solo quelle avvenute prima del suo inizio. Lo stesso vale per la prima lettura, iniziata con l'apertura.

**Notifiche**
- Una ogni 60 secondi per livello. Le trattenute escono con la successiva o, trascorso il tempo, da `tick`. Una segnalazione chiusa nel frattempo esce dalle trattenute; una che sale a `High` passa a `High`.
- Ora che torna indietro: l'attesa riparte dall'ora nuova, quindi non dura mai più di 60 secondi.

**Analisi dei file**
- `Core` tiene la coda e chiede un file alla volta, prima quelli delle segnalazioni di livello più alto. A coda piena (100) esce il meno importante: cento file innocui non devono nascondere quello vero.
- Solo percorsi su un disco (`X:\`), non `lossy`, senza firma `Microsoft`, con i fatti già noti. Se l'impronta manca, si usa il percorso.
- La stessa impronta con un altro percorso non si analizza di nuovo: il risultato già noto si passa al motore anche per la copia, che altrimenti sfuggirebbe.
- Se la risposta non arriva entro 5 minuti si passa al successivo. Con l'analizzatore guasto la coda aspetta.

**Archivio pieno o guasto**
- Una segnalazione non salvata resta in memoria (al massimo 500, escono prima le meno gravi), compare negli elenchi e si riprova ogni 10 secondi. La sua revisione è un numero oltre 2^63, che l'archivio non usa mai.
- Le azioni si rifiutano quando la segnalazione non è salvata o quando non si riesce a registrarle, e nulla viene modificato. Non si rifiutano solo perché ci sono 2.000 segnalazioni aperte: risolverle è l'unico modo per fare posto.
- Dopo un salvataggio fallito su disco l'archivio si riapre e si riscrive ciò che non era ancora sicuro.
- Archivio illeggibile alla partenza: si protegge lo stesso, in sola osservazione, con `id` che partono dall'ora attuale in millisecondi. Quando torna leggibile si usa solo se il suo ultimo `id` è inferiore: due segnalazioni non devono mai avere lo stesso.
- Un contenuto troppo grande per una riga riguarda solo quella segnalazione: non deve bastare a bloccare le altre azioni.

**Richieste**
- `authorize` per prima cosa. Chi avvia un controllo già in corso riceve `Busy`; fermarne uno che non c'è riesce.
- Valori predefiniti: sola osservazione attiva, regole YARA attive, registrazione completa degli script ed elenchi di impronte spenti.
- **Impostazioni nell'archivio:** riga nuova `settings`. I file esistenti non l'hanno e si aprono come prima. Se si perde, tornano i valori predefiniti, cioè la sola osservazione.
- Impostazioni ed elementi ignorati sono sul disco prima della risposta.
- Se il disco non conferma il salvataggio la richiesta fallisce e in memoria non cambia nulla. Quando l'archivio si riapre vale ciò che è rimasto sul disco: può contenere anche la modifica data per fallita, e in quel caso `SettingsChanged` e gli elenchi lo dicono.
- **Ignorare:** da segnalazione e indizio si ricava l'elemento con la tabella di `docs/rules.md`. Niente cartella per gli indizi forti, né la radice di un disco. Se tutti gli indizi sono ignorati la segnalazione diventa ignorata; togliendo l'elemento torna aperta.
- Una segnalazione con tutti gli indizi ignorati resta ignorata anche se le regole propongono ancora azioni: l'utente ha già deciso. Torna aperta con un indizio diverso.
- Togliendo un elemento, prima si riaprono le segnalazioni e poi si elimina la voce: se qualcosa fallisce a metà, ripetere la richiesta completa il lavoro. Si può ignorare anche una segnalazione non ancora salvata.

**Azioni**
- Ordine dei controlli: sola osservazione, segnalazione esistente, revisione, stato aperto, posizioni valide, archivio.
- Le azioni vietate da `plan` si registrano come passi falliti con `Refused`, dopo gli altri, così la cronologia le mostra e le posizioni restano le stesse.
- La risposta dice ciò che dirà la cronologia: se l'esito di un passo non si è potuto registrare risulta sconosciuto, e i passi non eseguiti vengono per ultimi, come `Refused`.
- Risolta se ogni azione proposta è riuscita, o non aveva più nulla da fare, in una qualunque esecuzione, e non è stata annullata. Ciò che è stato fatto prima dell'ultimo indizio non conta: può essere di nuovo da fare. Senza azioni proposte, un elenco vuoto la chiude: è l'unico modo per chiudere, per esempio, un rilevamento ricorrente.
- Una segnalazione risolta resta tale se la versione nuova non ha coppie nuove, né indizi più recenti, né azioni che non proponeva già: le regole possono proporre ancora ciò che è stato fatto. Il confronto è con la versione risolta, non con l'ora delle azioni, che può cambiare.
- Annullare un passo riapre la segnalazione risolta, mai una sostituita.
- Annullare, ripristinare ed eliminare restano possibili in sola osservazione: riguardano ciò che è già stato fatto.

**Quarantena**
- L'elenco viene dai passi `Quarantine` che si possono ancora annullare. `item` unisce esecuzione e passo.
- Ripristinare è annullare quel passo.
- A `System` mancano la dimensione del contenitore e l'eliminazione: si aggiungono `held_size(undo)` e `discard(undo)`, con una risposta predefinita di errore perché `tripwarden-win` continui a compilare finché non le realizza.
- **Eliminazione:** si registra `UndoStarted`, si elimina, poi si registra `Finished(AlreadyGone)`: ciò che si poteva ripristinare non c'è più, e l'archivio può dimenticare quel passo dopo 90 giorni. Se l'inizio non si può registrare non si elimina nulla. `UndoFinished(Err(AlreadyGone))` non basta come segno: lo restituisce anche un ripristino su un disco scollegato, che più tardi può riuscire.
- Un contenitore che non c'è più non si elenca. Se la dimensione non si può leggere, il file si elenca con dimensione 0.

## Passo 1: eventi, segnalazioni e notifiche

Ramo `service-findings`.

- [x] Partenza: ultimo `id`, ignorati, inventario; prima installazione; arresto durante la prima lettura
- [x] Segnalazioni: salvataggio, stesso contenuto, sostituite, riavvio con le stesse
- [x] Notifiche: attesa, riassunto, livello che sale, ora che cambia
- [x] Analisi: chi, una volta per impronta, copie, coda piena, nessuna risposta
- [x] Parti guaste, perdite, stato
- [x] Archivio pieno, guasto e illeggibile in ogni punto
- [x] Tutti gli scenari attraverso `Core`, con lo stesso esito del motore da solo
- [x] Controlli superati e PR aperta

## Passo 2: richieste, elementi ignorati e impostazioni

Ramo `service-requests`, a partire dal passo 1.

- [x] Riga delle impostazioni nell'archivio, con riscrittura e interruzioni
- [x] Ogni richiesta con entrambi i ruoli
- [x] Elenchi a pagine, anche con segnalazioni non salvate
- [x] Ignorare e non ignorare più, con la stessa interpretazione del motore
- [x] Impostazioni e `Controlla ora`
- [x] Controlli superati e PR aperta

## Passo 3: azioni, annullamento e quarantena

Ramo `service-actions`, a partire dal passo 2.

- [x] Esecuzione: revisione vecchia, aggiornamento durante l'azione, sola osservazione, passi vietati
- [x] Stato dopo le azioni e dopo l'annullamento
- [x] Cronologia, passi rimasti a metà
- [x] Quarantena: elenco, ripristino, eliminazione
- [x] Riavvio e archivio pieno in ogni punto di un'esecuzione e di un annullamento
- [x] Raffica di 100.000 eventi con memoria limitata; ora indietro di un giorno e avanti di un mese
- [x] Misure: eventi al secondo con l'archivio reale, memoria con 2.000 segnalazioni
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
