# Quinto giro di lavoro per il secondo agente

Per l'agente Claude sul Mac. Del quarto giro, L è unita e provata su Windows; K è stata rivista e i punti qui sotto sono ciò che resta. Finisci prima M ([quarto giro](fourth-round.md)), se è ancora aperta.

**Limite:** qui si scrive e si prova solo sul Mac. Valgono confini, modo di lavorare e consegna di [second-agent.md](second-agent.md).

## Prima di iniziare

- **Ramo di partenza:** `initial-development` aggiornato. Una PR per passo, nell'ordine N, O, P, Q, R. Non unire le PR.
- **Puoi modificare** `tripwarden-core`, `tripwarden-rules`, `tripwarden-replay`, `tripwarden-service`, `tripwarden-store`, `tripwarden-protocol`, `tripwarden-explain`, `tripwarden-actions`. **Non toccare** `tripwarden-win`, `tripwarden`, `tripwarden-scan`, `tripwarden-intel`, `xtask`, i workflow.
- Se un tipo nuovo impedisce a `tripwarden-win` o `tripwarden` di compilare, aggiungi lì solo il minimo (un ramo di `match`, un campo) e dillo nella PR. Verifica con `cargo check --target x86_64-pc-windows-msvc --all-targets`.
- Ogni correzione parte da un test che fallisce sul codice attuale. Se un punto è sbagliato, non cambiare il codice e spiega perché nella PR.

## Già fatto dal primo agente su `tripwarden-intel`

Dopo un download senza alcun dato si riprova dopo un'ora, come per gli elenchi di impronte: all'avvio la rete può non essere ancora pronta.

## N. Ciò che resta delle correzioni K

Chi attacca può creare a costo zero migliaia di programmi, file e avvii automatici. Oggi può ancora usarli per nascondere quello vero.

1. **Grave: la valanga stessa deve essere una minaccia.** Verificato sul codice: circa 1.500 segnalazioni `Review` mettono da parte quella vera e ne annullano la notifica; altre 500 la fanno eliminare (`store.rs`, `room_for_a_finding`, tratta `SetAside` come chiusa). Lo stesso vale con molte `High` a basso costo: dalla duemilesima restano in memoria e un riavvio le perde. Atteso:
   - quando in poco tempo si mettono da parte molte segnalazioni, o i posti per le `High` finiscono, una sola segnalazione `High` lo dice, con notifica, con i programmi che le hanno causate quando si conoscono, e si aggiorna invece di moltiplicarsi. Ha sempre posto;
   - tra le chiuse, si eliminano prima quelle decise dall'utente o sostituite, poi quelle messe da parte;
   - una segnalazione messa da parte prima di essere notificata viene notificata comunque, anche solo dentro quella riassuntiva.
2. **Grave: un file scartato dalla coda non viene più richiesto.** Verificato: `analysis.rs`, `enqueue`. Era il punto K2; il limite è passato da 100 a 1.000, ma il file scartato torna solo se la sua segnalazione cambia. Atteso: quando la coda ha di nuovo posto, si riguardano le segnalazioni aperte non ancora analizzate, dalla più importante, con costo e memoria limitati. Prova con molti più file del limite.
3. **Medio: la copia numero 101 non riceve un risultato già noto.** Verificato: `want_file` torna `None` prima di guardare `content.result`. Atteso: se il risultato esiste, si dà sempre, senza bisogno di un posto.
4. **Medio, da misurare:** 1.000 contenuti in attesa con 100 percorsi lunghi ciascuno possono occupare decine di MB. Atteso: un limite complessivo, non solo per contenuto.
5. **Basso:** una segnalazione già `Resolved` o `Ignored` che la memoria non può tenere viene scritta come `SetAside` (`archive.rs`, `set_outdated_aside`): si perde la decisione dell'utente.
6. **Basso, da confermare:** Defender riattivato e poi disattivato di nuovo mentre la prima segnalazione è ancora aperta: dopo un riavvio non c'è notifica.
7. **Basso:** il formato dell'archivio è cambiato (`Record::SetAside`, `State::SetAside`) e la versione è rimasta 1. Atteso: 2, continuando a leggere la 1, così un servizio più vecchio rifiuta l'archivio invece di mostrare aperte le segnalazioni messe da parte.

## O. File che non si possono esaminare

Un file oltre 512 MiB, o che resta trattenuto troppo a lungo, oggi arriva con tutti i dati sconosciuti: basta gonfiare un programma per sfuggire alle regole sui programmi non firmati.

- In `FileFacts` un campo facoltativo, assente nei file già salvati, che dica perché l'esame non è completo: troppo grande, trattenuto da un altro programma, illeggibile. Il primo agente lo compila in `tripwarden-win`.
- Una regola nuova: un programma non esaminabile che parte da una cartella scrivibile dall'utente o da un avvio automatico è un indizio debole; insieme a un altro indizio si comporta come non firmato. Giochi e programmi di installazione grandi e legittimi sono comuni: da sola non deve mai superare `Info`. Scenari in `tripwarden-replay` per entrambi i casi.

## P. Azioni che durano a lungo

Il motore aspetta la fine di ogni azione: la quarantena di un file grande lo ferma fino a 11 minuti, e intanto gli eventi si accumulano.

- `Core` avvia un'azione e riceve il risultato più tardi, con una chiamata separata. Nel frattempo continua a trattare eventi e richieste.
- Una sola azione alla volta; una seconda richiesta riceve una risposta chiara, "occupato".
- Restano valide le garanzie attuali: inizio scritto nell'archivio prima di agire, interruzione in ogni punto riconosciuta alla partenza, annullamento, nessuna azione su dati cambiati nel frattempo.
- Un risultato che non arriva mai deve poter essere dichiarato perso da chi chiama.
- Proponi tu la forma del tratto `System`: il primo agente adatta `tripwarden` dopo l'unione.

## Q. Messaggi di `Controlla ora`

- Ogni controllo ha un numero e un autore. Solo l'autore o un amministratore lo interrompe.
- Un intervallo minimo tra due controlli dello stesso utente, e una risposta che dice quando si può riprovare.
- Un messaggio di fine con esito: completo, interrotto da qualcuno, fallito. Con quanti elementi letti, quanti no e quante analisi ancora in attesa.
- Chi si collega dopo può sapere come è finito l'ultimo controllo.

## R. Altri punti in cui il malware si installa

Tipi in `tripwarden-core` e regole; la lettura da Windows la scrive il primo agente.

- **Estensioni dei browser installate dall'esterno** (Chrome, Edge, Firefox): browser, identificativo, origine (criterio di gruppo, registro, file), eventuale indirizzo da cui si aggiorna. Una installata da un criterio su un PC non gestito è un indizio medio.
- **Proxy** di Windows e script di configurazione automatica: un proxy su questo stesso PC gestito da un programma non firmato è un indizio medio; da solo un proxy non lo è.
- **File `hosts`**: solo le righe che deviano siti di sicurezza, aggiornamenti o banche; mai quelle che bloccano pubblicità verso `0.0.0.0` o `127.0.0.1`, salvo siti di sicurezza e aggiornamenti.
- **Collegamenti dei browser** con un indirizzo o un'opzione aggiunta al comando.

Per ognuno: evento "aggiunto", "cambiato", "rimosso" e "già presente", soggetto stabile per ignorarlo, testo in `tripwarden-explain`, azione proposta solo se si può annullare. Testi che arrivano da Windows sempre limitati in lunghezza. Scenari buoni e cattivi in `tripwarden-replay`.

## Consegna

Come i giri precedenti: descrizione con contesto, prove eseguite sul Mac, che cosa va verificato su Windows e che cosa resta aperto. Ripeti le misure del terzo giro dopo N e P e riporta le differenze.
