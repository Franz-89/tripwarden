# Quinto giro di lavoro per il secondo agente

Per l'agente Claude sul Mac. Il quarto giro (K, L, M e la correzione sulla chiusura) è unito e provato su Windows. Ottimo lavoro. Una revisione indipendente ha trovato i punti della sezione N: sono ciò che resta.

**Limite:** qui si scrive e si prova solo sul Mac. Valgono confini, modo di lavorare e consegna di [second-agent.md](second-agent.md).

## Prima di iniziare

- **Ramo di partenza:** `initial-development` aggiornato. Una PR per passo, nell'ordine N, O, P, Q, R. Non unire le PR.
- **Puoi modificare** `tripwarden-core`, `tripwarden-rules`, `tripwarden-replay`, `tripwarden-service`, `tripwarden-store`, `tripwarden-protocol`, `tripwarden-explain`, `tripwarden-actions`. **Non toccare** `tripwarden-win`, `tripwarden`, `tripwarden-scan`, `tripwarden-intel`, `xtask`, i workflow.
- Se un tipo nuovo impedisce a `tripwarden-win` o `tripwarden` di compilare, aggiungi lì solo il minimo (un ramo di `match`, un campo) e dillo nella PR. Verifica con `cargo check --target x86_64-pc-windows-msvc --all-targets`.
- Ogni correzione parte da un test che fallisce sul codice attuale. Se un punto è sbagliato, non cambiare il codice e spiega perché nella PR.

## Già fatto dal primo agente su `tripwarden-intel`

Dopo un download senza alcun dato si riprova dopo un'ora, come per gli elenchi di impronte: all'avvio la rete può non essere ancora pronta.

## N. Ciò che resta di K e M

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
7. **Basso:** il formato dell'archivio è cambiato (`Record::SetAside`, `State::SetAside`, `State::Dismissed`) e la versione è rimasta 1. Atteso: 2, continuando a leggere la 1, così un servizio più vecchio rifiuta l'archivio invece di mostrare aperte le segnalazioni messe da parte.
8. **Medio: un file rimosso da un'altra segnalazione torna in silenzio.** Una segnalazione su `a.exe` è chiusa con `Dismiss`; un'altra, più tardi, mette `a.exe` in quarantena. Se il file torna uguale, la prima lo considera ancora "lasciato lì dall'utente". Atteso: ogni file messo in quarantena dopo la chiusura smette di essere conosciuto da tutte le segnalazioni `Dismissed`, subito e dopo un riavvio; vale anche per una quarantena interrotta di cui non si sa l'esito.
9. **Basso:** un soggetto chiuso con `Dismiss` che torna con un'azione nuova non viene notificato, se un'altra segnalazione aperta condivide un indizio (`findings.rs`, `judge_new`: un'azione nuova non azzera `told`).
10. **Basso:** due segnalazioni chiuse separatamente si riaprono se dopo un riavvio i loro indizi finiscono nella stessa (`judge_again` guarda solo la propria storia).
11. **Basso:** se la scrittura riesce ma `sync` fallisce, la risposta è un errore ma sul disco può restare `Dismissed`.
12. **Basso:** `moved_away` legge fino a 10.000 passi, dati di annullamento compresi, sul thread del motore a ogni chiusura. Atteso: leggere solo quelli della segnalazione, e nulla se non ce ne sono di chiuse.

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

## S. Correzioni a N e R

N (richiesta 31), O (30) e R (32) sono unite in `initial-development`. La revisione, fatta leggendo il codice, ha trovato questo. Riproduci ogni difetto con un test prima di correggerlo; se uno non è vero, scrivi perché.

Da correggere:

- **Opzioni dei collegamenti nascoste con le virgolette.** `tokens()` non legge gli argomenti come Windows: `--x=\" --load-extension=C:\evil` e `' --load-extension=C:\evil` non danno nulla. Per i collegamenti serve la divisione di Windows (barra rovesciata e virgolette, nessun apice singolo), poi togliere gli spazi ai lati di ogni argomento.
- **Mettere in quarantena il programma di un proxy lascia il PC senza web:** l'impostazione resta e punta a una porta chiusa. Finché non c'è un'azione annullabile che toglie il proxy, il testo dell'azione deve dirlo.
- **Manca l'utente** nei quattro tipi nuovi. Proxy, estensioni e collegamenti sono per utente e il servizio li legge tutti: due utenti con `127.0.0.1:8080` serviti da programmi diversi condividono la chiave, e la rimozione dell'uno cancella l'altro. Serve l'ambito (tutto il PC, oppure un utente con il suo identificativo) nei tipi e nelle chiavi. Il primo agente aspetta questo prima di scrivere la lettura da Windows.
- **Argomenti confrontati dopo il taglio a 2.048 caratteri:** un'opzione aggiunta oltre il taglio non cambia nulla ed è coperta da ciò che era ignorato. Va confrontata anche un'impronta del testo intero.
- Un collegamento o un'estensione che torna innocuo con "aggiunto" deve valere come rimosso.
- Un file `hosts` troppo grande o illeggibile deve potersi dire: altrimenti basta gonfiarlo.
- Le segnalazioni di R devono potersi ignorare anche nel servizio (`ignore.rs`), e le righe `hosts` dello stesso tipo stare in una segnalazione sola.
- `show` deve scrivere il programma del proxy e quello del collegamento.

Minori:

- Opzioni pericolose da valutare: `ssl-key-log-file`, `allow-running-insecure-content`, `marionette` per Firefox.
- "Notificato" si scrive quando la notifica è emessa, non quando qualcuno la riceve: da decidere insieme all'interfaccia, per ora solo un appunto nella richiesta.

## T. Correzioni a P e Q

Le richieste 33, 34 e 35 sono unite. Il primo agente ha già corretto lì due cose: un controllo chiesto con privilegi di amministratore non si ferma senza, e `tripwarden check` dice come è finito il controllo anche se il servizio si arresta. Il lavoro fuori dal filo del motore, in `tripwarden` e `tripwarden-win`, lo sta facendo il primo agente, insieme a `Execute` che parte ancora dopo che le azioni sono state spente (`actions.rs`): non toccare quei punti.

- Se durante un'azione la segnalazione viene unita a una nuova, `may_begin` e `end_run` guardano ancora il numero vecchio: seguire `supersedes`.
- Un annullamento perso o scaduto può avere rimesso il file al suo posto: la segnalazione deve riaprirsi anche quando l'esito è sconosciuto.
- `StopCheck` senza numero può fermare il controllo successivo: aggiungerlo, facoltativo.
- Un controllo non ha una durata massima, e ora solo l'autore o un amministratore lo ferma: oltre un limite deve finire come `Incomplete`.
- `analyses_waiting` non conta i file rimasti fuori dalla coda: contarli o dire che è un minimo.

## Consegna

Come i giri precedenti: descrizione con contesto, prove eseguite sul Mac, che cosa va verificato su Windows e che cosa resta aperto. Ripeti le misure del terzo giro dopo N e P e riporta le differenze.
