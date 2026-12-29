# Tripwarden: piano del servizio

> **Per chi esegue:** usare superpowers:subagent-driven-development o superpowers:executing-plans, un compito alla volta. I passi usano `- [ ]`.

**Obiettivo:** un servizio Windows che raccoglie, collega gli indizi, conserva le segnalazioni ed esegue le azioni confermate, usabile da terminale. L'interfaccia grafica viene dopo.

**Architettura:** il servizio unisce `Collector`, `RulesEngine`, archivio e messaggi. L'analizzatore è un processo separato con privilegi minimi. Le azioni passano solo da richieste di un amministratore.

**Progetto:** [documento approvato](../superpowers/specs/2026-12-27-tripwarden-design.md), [regole](../rules.md), [secondo giro del Mac](../handoff/second-round.md)

## Vincoli globali

- Limiti: 1% di un core e 60 MB in tutto a riposo, analizzatore escluso perché si chiude da solo.
- Sul PC di sviluppo non si installa il servizio, non si creano avvii automatici né esclusioni e non si eseguono azioni reali. Queste prove si fanno nella macchina virtuale.
- Il servizio non interpreta mai il contenuto di un file sospetto e non apre percorsi di rete.
- Una parte che si guasta non ferma le altre e risulta nello stato.

## Attenzione particolare

- Arresto improvviso durante un'azione: al riavvio si vede il passo rimasto a metà, senza ripeterlo. (Compito 4)
- File sostituito tra la segnalazione e la quarantena: l'azione si ferma. (Compito 4)
- Un utente normale che chiede un'azione o finge di essere l'interfaccia: rifiutato. (Compito 3)
- Raffica di eventi con il motore lento: memoria limitata, perdita contata. (Compito 1)
- PC sospeso e riattivato, ora cambiata: nessuna raffica di segnalazioni. (Compito 1)

## Compito 1: raccolta, regole e archivio insieme

Dipende da: parte I del Mac ([terzo giro](../handoff/third-round.md)).

- [x] Provare e unire le PR corrette delle parti A, B e D.
- [x] Ciclo del servizio: eventi, motore, archivio. Coda limitata; una perdita è un evento.
- [x] Alla partenza: inventario precedente dall'archivio, ultimo `id`, elementi ignorati.
- [x] Conservare i fatti sui file tra un avvio e l'altro, con le stesse verifiche di identità della memoria attuale. Su questo PC il secondo avvio legge 2 file invece di 258.
- [x] Correggere i punti rimasti della revisione del servizio: protezione attiva anche senza pipe, stato che dice sempre il vero, cartella dei dati sotto una cartella altrui, richieste degli utenti che rallentano gli eventi, azioni iniziate durante l'arresto.
- [x] Misurare il servizio completo a riposo per 30 minuti (versione ottimizzata): obiettivo 1% di CPU e 60 MB. Risultato: 0,42% e 18,6 MB ([misure](../bench.md)).
- [x] Correggere i difetti della seconda revisione: fatti conservati di un file cambiato, file enormi, azioni che superano il limite, collegamenti trattenuti, pause dell'analizzatore.
- [x] Un registro di Windows che elimina i record vecchi non deve sembrare svuotato, e record persi una volta non devono far dichiarare guasta la raccolta.
- [ ] Prova di molte ore: la memoria non deve crescere di continuo. Fatta per sei ore (`docs/bench.md`): entro il limite, ma cresce ancora piano. Da ripetere con le tabelle dimezzate. Ripetuta per due ore con i limiti in byte: ferma quando il PC è calmo, cresce quando altri compilano; il ritorno dopo una lunga calma nel servizio non si è ancora visto.
- [x] Un file che non si può esaminare (oltre 512 MiB, trattenuto, illeggibile) dà un indizio; quelli trattenuti si riprovano quattro volte in dieci minuti.
- [x] Il motore non aspetta la fine di un'azione: i passi vanno uno alla volta su un filo proprio, con un limite di tempo, e l'esito torna nella coda. Dopo che le azioni sono state spente, o all'arresto, non parte nessun passo nuovo.
- [ ] Provare nella macchina virtuale un'azione lunga: quarantena e ripristino di un file grande, arresto del servizio nel mezzo.
- [x] Eventi veri di questo PC attraverso il motore per 30 minuti, senza installare nulla: [osservazione](../observation.md).

## Compito 2: analisi dei file

- [x] Avviare `tripwarden-scan` con privilegi minimi, senza rete, 300 MB di memoria e chiusura insieme al servizio.
- [x] Il servizio apre il file e invia solo il contenuto. I file solo online non si scaricano.
- [x] Analisi solo con almeno un indizio medio o da `Controlla ora`, da un solo thread insieme a Defender. Gli avvii di programmi aspettano l'uno l'altro, così nessuno eredita i canali dell'analizzatore.
- [x] Aggiornamento delle regole YARA una volta al giorno: scaricate solo dagli indirizzi ammessi, compilate nel processo isolato, usate senza riavvio. Prova con il pacchetto vero: 5.091 regole in 3,1 s, 169 MB nel compilatore.
- [x] Primo aggiornamento scaricato dal programma stesso, dal vero GitHub, con il consenso dell'utente (2026-12-28): 5.091 regole installate 4 s dopo l'inizio del controllo, usate subito e di nuovo dopo un riavvio.
- [x] Defender su richiesta per lo stesso file, leggendo codice di uscita e testo.
- [x] Impronte: `Download` via HTTPS senza mai scrivere l'indirizzo nei messaggi. Chiave conservata solo per il sistema.
- [x] Misurare memoria e tempi con le regole YARA Forge ([risultati](../bench.md)). Sul disco le regole restano solo compresse o cifrate, altrimenti Defender le scambia per malware.

## Compito 3: servizio e messaggi

Dipende da: parte F del Mac.

- [x] Scrivere installazione, avvio, arresto e disinstallazione da terminale ([istruzioni](../install.md)), con prove su cartelle temporanee.
- [ ] Provarle nella macchina virtuale. Il file delle regole YARA deve essere leggibile dal contenitore (`sandbox::container_sid`). Provare l'analizzatore avviato dal sistema, nella macchina virtuale. Cartella dei dati accessibile solo a sistema e amministratori.
- Cartella della quarantena: la cartella che la contiene deve appartenere a SYSTEM o agli amministratori e nessun altro deve potervi eliminare o rinominare (il servizio la crea così se manca). Se esiste già ed è di qualcun altro, il servizio la rifiuta: prenderne possesso spetta all'installazione.
- [x] Named pipe: solo locale, ruolo letto dal token di chi si collega, numero di connessioni limitato, un'altra applicazione che ha già il nome viene riconosciuta.
- [x] Segnalare all'utente se il nome della pipe è già occupato: il servizio continua a proteggere e riprova, lo scrive nel registro eventi di Windows, e i comandi dicono che cosa fare.
- [ ] Provare la pipe con il servizio come sistema, e la scrittura vera nel registro eventi.
- [x] Comandi `tripwarden status` e `check`.
- [x] Comandi per decidere su una segnalazione: `show`, `act`, `dismiss`, `undo`, `history`, `quarantine`, `restore`, `delete`, `ignore`, `ignored`, `unignore`, `set`. Quelli che cambiano qualcosa chiedono un terminale di amministratore.

## Compito 4: azioni e quarantena

Dipende da: parti G e H del Mac.

- [x] Implementare `System` su Windows: processo aperto e verificato con la sua ora di avvio; file verificato e spostato tramite lo stesso handle, ricontrollando su di esso che non stia in `Windows` (giunzioni). Una richiesta alla volta.
- [x] Copia di avvii automatici ed esclusioni prima di rimuoverli; ripristino identico.
- [x] Defender gestito da un'organizzazione: esito `Managed`.
- [ ] Ogni azione, il suo annullamento e un arresto a metà provati nella macchina virtuale.
- [ ] Nella macchina virtuale: servizi, attività pianificate, WMI e preferenze di Defender reali (test ignorati in `actions/tests/machine.rs`).
- [x] Azioni su un thread separato con un limite di tempo: servizi, attività pianificate o file che un altro programma trattiene non devono fermare il servizio. Finché una è bloccata, le altre sono rifiutate.

Limiti noti: un file con più nomi (collegamenti fisici) non va in quarantena; cifratura e compressione NTFS non si conservano; un'attività o un servizio viene disattivato, mai eliminato.

## Compito 5: `Controlla ora`

- [x] Inventario completo di avvii automatici, attività, servizi, WMI, esclusioni e processi attivi, con i file riletti da capo.
- [x] Interrompibile, bassa priorità, avanzamento. Su questo PC: 25 s, un quarto di un core, 15 MB, 881 elementi esaminati su 1.007, nessun avviso ripetuto ([codice](../../crates/tripwarden-win/src/check.rs)).
- [x] Estensioni dei browser installate dall'esterno, proxy, file `hosts` e collegamenti dei browser: tipi, regole, testi, comandi e voci ignorate.
- [x] Le stesse quattro posizioni: lettura da Windows, all'avvio e a ogni cambiamento.
- [ ] Capire perché la memoria del servizio sale su un PC che compila e non scende dopo.
- [x] Protocollo: numero e autore del controllo, cinque minuti tra due controlli dello stesso utente, messaggio di fine con esito, elementi non letti e analisi in attesa.
- [ ] Provare i messaggi del controllo sulla pipe vera, con e senza privilegi, e con due utenti.
- [x] Collegare `tripwarden-cli` al programma: JSON, codici di uscita, `watch`, aiuto (`docs/handoff/command-line.md`). Usare `Finding::breaks_proxy` al posto della funzione in `commands.rs`.
- [x] Collegare `scan`: più risposte in attesa nel motore, tempi più lunghi sulla pipe, dati del file prima del risultato.
- [ ] Provare `scan` con il servizio installato, nella macchina virtuale: file EICAR, nomi brevi, collegamenti tra cartelle, unità di rete, Ctrl+C durante un'attesa.
- [ ] Provare con un disco vero montato in una cartella, con e senza lettera: i file degli eventi vengono letti, `scan` non entra dalla cartella (il codice c'è, manca la prova).
- [x] I file letti senza richiesta si aprono seguendo i collegamenti uno per uno, solo verso dischi di questo PC.
- [x] Quarantena di un file che sta dietro un collegamento tra cartelle: la segnalazione porta il percorso reale, lo mostra con quello visto e agisce lì. Dietro un collegamento è proposta solo per ciò che il file contiene.
- [ ] Provare a mano una cartella di avvio o di collegamenti tenuta bloccata da un altro programma, una negata e un disco davvero lento.
- [ ] Sorgente `Tripwarden` del registro eventi: il codice la registra all'installazione e la toglie alla disinstallazione. Da vedere nella macchina virtuale che il messaggio non abbia la riga di avviso.
- [x] Chiamare `places_listed` dopo ogni lettura completa delle nuove posizioni.
- [x] Cartelle di collegamenti e di avvio con troppe voci: lette a turni fino in fondo, prima i file notificati. Nel caso peggiore, con 100.000 voci finte, circa due ore; con migliaia di file bloccati, di più.
- [x] Una cartella riempita apposta diventa una segnalazione. Quelle in rete, su dischi assenti o dietro un collegamento si vedono solo nello stato.
- [ ] Provare le nuove posizioni con il servizio come sistema: cartelle e registro degli altri utenti, collegati e scollegati, chiavi negate, disconnessione durante una lettura.
- [x] La messa in ascolto delle cartelle e la lettura di quelle di avvio non fermano più il thread che sorveglia.
- [ ] Falsi allarmi di Defender sui nostri programmi: il 28 dicembre 2026 ha messo in quarantena un programma dei test (`Bearfoos.A!ml`, giudizio automatico su un file senza firma). Prima di pubblicare: firma del codice, prova dei programmi finali con Defender e segnalazione a Microsoft dei falsi allarmi.
- [x] `tripwarden-win`: dare una chiave segreta alle impronte tenute in memoria (`monitor.rs` `digest_of`, `places/hosts.rs` `said`, `places/reader.rs` `digest`), come ha fatto il Mac nel servizio.
- [ ] Provare a mano: rinominare per pochi secondi, poi per più di dieci minuti, il file di un programma segnalato che gira, e guardare `show` (file spariti riletti dopo 5, 30, 90 secondi e 10 minuti).
- [ ] Provare a mano `--yes --revision N` su un programma che riparte ogni secondo, e un file tenuto bloccato e poi cancellato mentre il suo programma gira.
- [ ] Riconoscere il programma delle attività pianificate che avviano un oggetto COM (124 su questo PC).

## Compito 6: interfaccia

[Progetto](../superpowers/specs/2026-12-29-tripwarden-ui-design.md). Il modello portabile lo scrive il Mac ([settimo giro](../handoff/seventh-round.md)).

- [x] Crate `tripwarden-ui` con le basi grafiche di RustTaskManager e una schermata disegnata in memoria con dati inventati. Mostrare le immagini all'utente.
- [x] Finestra vera: barra in alto, schede, segnalazioni con altezza variabile, scorrimento, tastiera, tema, DPI.
- [x] Unire `tripwarden-view` e collegare la finestra e l'icona, con riconnessione. Provato con un servizio finto sulla pipe.
- [x] Finestra e icona con il servizio vero in sola osservazione, non installato: lettura, arresto e riavvio del servizio con riconnessione.
- [x] Icona vicino all'orologio, notifiche, una sola finestra per sessione, con dati inventati. Misurata: 1,4 MB, CPU nulla.
- [x] Icona: si vede su barra chiara e scura, con forme diverse per ogni stato.
- [ ] Icona: clic veri del mouse, notifica vista sullo schermo.
- [x] Testi inglesi della finestra e dell'icona, da `tripwarden-view`.
- [ ] Unire l'[ottavo giro](../handoff/eighth-round.md) del Mac: meno pulsanti, testi mancanti (tre sono scritti in `decide.rs`), punti minori della revisione.
- [x] `--decide`: rilettura, conferma con percorsi interi, esito; rifiuto se la cartella del programma è modificabile da altri. Disegna solo con i caratteri della cartella di Windows. Provato con il servizio finto, senza la conferma di Windows.
- [x] `--decide`: se il disegno fallisce sempre, la finestra si ridisegna di continuo (non conferma mai). Fermarsi con un messaggio dopo qualche tentativo.
- [x] `analyzer.rs`, `run`: un programma di analisi che sta finendo può far segnare come fallito il file successivo finché non cambia. Riprovare una volta con un programma nuovo.
- [x] Accessibilità (UI Automation, provata con un client vero nelle prove), contrasto elevato con i colori dei temi di Windows, cambio di DPI in finestre vere.
- [ ] Provare con l'Assistente vocale o NVDA, il contrasto elevato di Windows acceso e un secondo schermo.
- [x] Misure con il servizio vero: icona 1,6 MB, finestra 9,1 MB, CPU nulla in 30 secondi a riposo.
- [x] L'installazione porta anche la finestra: programma, icona all'accesso di ogni utente, menu Start; aggiornamento e disinstallazione chiudono le icone. Provata con cartelle temporanee e un sistema simulato.
- [x] Un utente comune che tiene bloccati i file non può fermare l'installatore per sempre né lasciare il servizio senza programma: i tre programmi restano della stessa versione, vecchia o nuova.
- [ ] Nella macchina virtuale: decisioni con la conferma di Windows, più utenti, avvio con Windows.
- [ ] Nella macchina virtuale: passi 7, 9 e 10 di [install.md](../install.md), con la corrente tolta durante un aggiornamento.

## Compito 7: verifica

- [ ] Macchina virtuale: l'utente autorizza e attiva Hyper-V; simulazioni innocue per ogni regola media e forte.
- [ ] Misure del servizio completo. Revisione di un agente che non ha scritto il codice.
- [ ] CI verde. Archiviare il piano.
