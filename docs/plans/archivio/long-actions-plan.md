# Parte P: azioni che durano a lungo

**Obiettivo:** un'azione lunga, come la quarantena di un file molto grande, non ferma più il motore. Il cuore del servizio la avvia, continua a trattare eventi e richieste, e riceve il risultato più tardi. Tutte le garanzie di prima restano.

**Dove:** `tripwarden-actions`, `tripwarden-service`, `tripwarden-protocol`; in `tripwarden` solo il minimo.

## Decisioni

**Lavori** (`job.rs` in `tripwarden-actions`, `jobs.rs` in `tripwarden-service`)
- `Core` non chiama più `System`. Consegna un lavoro alla volta (`Output::Job`), numerato: sono dati, si eseguono su qualunque thread con `job.run(&mut system)`, e il risultato torna con `Core::job_done`.
- Ogni passo sono due lavori: leggere ciò che serve per annullare, poi cambiare. In mezzo il cuore scrive l'inizio sul disco. Senza quella scrittura il secondo lavoro non esiste.
- `run` e `undo` di `tripwarden-actions` restano, costruiti sugli stessi pezzi: le loro prove valgono anche per il nuovo percorso.

**Risposta**
- `Core::handle` risponde subito (`Reply::Now`) o dice con quale numero arriverà la risposta (`Reply::Later`), che esce come `Output::Answer` dopo l'ultimo lavoro. Chi ha chiesto può essersene andato: il lavoro va avanti lo stesso.
- Una sola richiesta alla volta tra azioni, annullamento, ripristino ed eliminazione: le altre ricevono `ActionRunning`. Lo stesso per chiudere o ignorare la segnalazione su cui si lavora. `Busy` resta per il resto. `PROTOCOL_VERSION` 6.

**Ciò che cambia intanto**
- La segnalazione si rilegge alla fine: si risolve solo se tutto ciò che propone adesso è stato fatto.
- Se durante l'esecuzione arriva qualcosa che l'avrebbe riaperta, i passi già finiti non contano. Non si usano gli orari: l'orologio può tornare indietro.
- Dopo un annullamento riuscito la segnalazione si riapre subito, senza aspettare gli altri passi: un'interruzione non la lascia chiusa.
- Se si torna a "solo osservazione" o si chiede l'arresto, finisce solo il passo in corso.

**Lavori persi**
- Con `Core::job_lost` il passo resta con esito sconosciuto, come dopo un'interruzione; il resto non si esegue; la risposta lo dice; il cuore è di nuovo libero.
- Un risultato che arriva dopo si riconosce dal numero e non cambia nulla: lo storico dice già che l'esito non è noto e il passo si può annullare.
- Anche un annullamento o un'eliminazione con esito sconosciuto restano a metà nello storico, come già le azioni.

**Dimensioni dei file in quarantena**
- L'elenco risponde subito con le ultime dimensioni lette. Si leggono con un lavoro a parte: all'avvio, dopo ogni azione e dopo ogni elenco, al massimo 100 file al secondo e mai durante un'azione.
- Un file tolto a mano dalla cartella sparisce dall'elenco un secondo dopo la prima richiesta, non subito. Una dimensione ancora ignota è zero, come già quando non si poteva leggere.

## Passi

- [x] Lavori e risposte in `tripwarden-actions`
- [x] Lavori, risposte più tardi, "occupato" e lavori persi in `tripwarden-service`
- [x] Codice nuovo nel protocollo, `tripwarden` adattato
- [x] Prove: interruzione a ogni lavoro, due thread veri, cambiamenti nel frattempo
- [x] Misure ripetute, controlli completi, consegna

## Misure

Su un Mac in release, prima e dopo, due esecuzioni alternate, con altri programmi in uso. Obiettivi: 20.000 eventi al secondo e 40 MB.

| Prova | Prima | Dopo | Dopo, con un'azione in corso |
|---|---|---|---|
| Uso ordinario | 492.000–510.000 | 494.000–545.000 | 477.000–487.000 |
| Uno sospetto su 20 | 194.000–200.000 | 179.000–202.000 | 183.000–193.000 |
| Archivio riempito di proposito | 93.000–95.000 | 40.000–72.000 | 74.000–75.000 |
| Una segnalazione che cambia a ogni programma | 3.500–4.800 | 2.700–4.800 | 2.100–4.700 |
| Memoria massima | 39,5 MB | 39,5 MB | 39,5 MB |

Le ultime due prove di velocità aspettano il disco, che altri programmi stavano usando: ripetute più tardi, anche il codice di prima è sceso a 13.000–41.000 e 1.800–4.000. Le istruzioni eseguite, che non dipendono dal carico, sono 215,4 miliardi prima e 216,0 dopo (+0,3%).

Prima, con un'azione in corso, gli eventi trattati al secondo erano zero.
