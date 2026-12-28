# Parte K: correzioni del cuore del servizio

**Obiettivo:** una minaccia nuova non resta mai nascosta e non va mai persa, per errore o perché qualcuno riempie di proposito l'archivio, la coda o una segnalazione.

**Dove:** `tripwarden-service`, `tripwarden-store`, `tripwarden-protocol`; `tripwarden-rules` solo per la lunghezza delle segnalazioni.

## Decisioni

**Fatti già noti** (`facts.rs`)
- Un fatto è la coppia regola e soggetto, l'ora dell'indizio e il contenuto del file di cui parla. Stato e notifica si ereditano solo se ogni indizio della nuova segnalazione è un fatto già noto a una precedente.
- È lo stesso fatto: la stessa istanza di un processo; una voce `Present`; un indizio con un'ora già nota.
- Contenuti diversi dello stesso file sono sempre fatti diversi. Vale anche per il file avviato da una voce di avvio automatico non firmata; non per l'altra regola sugli avvii, dove il file è un programma di Windows e cambia a ogni aggiornamento.
- `Defender` disattivato e i file si rileggono a ogni avvio con l'ora del momento: finché la precedente è aperta sono invariati, dopo la chiusura sono fatti nuovi. Un file senza impronta non si può confrontare: si notifica.
- I rilevamenti di `Defender` si rileggono dalla sua cronologia di 30 giorni, i più vecchi prima: uno con un'ora precedente all'ultima nota è storia. Se l'orologio è più indietro dell'ultima ora nota non si può dire, e si notifica.
- Una sola precedente aperta che parla della stessa cosa tiene aperta la nuova. Una segnalazione aperta non è mai sostituita da una chiusa.
- Dentro la stessa esecuzione nulla cambia: una segnalazione aperta si notifica di nuovo solo se sale di livello.

**Posto per `High`**
- Al massimo 1.500 segnalazioni `Review` aperte su 2.000 posti. Oltre, o quando a una `High` o `Review` serve un posto e non ce n'è, il servizio chiude la `Review` aperta che non cambia da più tempo, con lo stato `SetAside`.
- `SetAside` non è una scelta dell'utente: indizi nuovi la riaprono, dopo un riavvio la stessa cosa è di nuovo aperta senza notifica, e l'utente può ancora agire, ignorarla o chiuderla.
- L'archivio conta quante sono state messe da parte. Il numero resta dopo la rimozione della voce e dopo un riavvio. Si chiede con `Request::SetAside`: un campo nuovo in `Status` non farebbe più compilare i test di `tripwarden`.
- `PROTOCOL_VERSION` 3. Il formato dell'archivio resta 1: un archivio esistente si apre com'è.
- Con 2.000 segnalazioni `High` aperte resta il comportamento di prima: le successive stanno in memoria, al massimo 500, e lo stato dice che l'archivio non salva.

**Uscita dalla memoria a disco guasto**
- Escono prima le segnalazioni chiuse, poi quelle di livello più basso, poi le più vecchie. Chi esce viene dimenticato anche dai confronti: il prossimo cambiamento è una novità.
- Se l'archivio ne ha una versione vecchia, quella risulta `SetAside`, subito per chi la chiede e sul disco appena si può scrivere.

**Coda delle analisi**
- Una sola coda di 1.000 file invece di 100 più un secondo elenco: stesso effetto, meno codice. Costa circa 0,4 MB con percorsi ordinari.
- A parità di livello passano prima i file di un avvio automatico. Una copia più importante alza l'importanza dell'analisi in attesa.
- Con 100 posizioni note, una copia in un avvio automatico prende il posto di una copia ordinaria; se sono tutte di avvii automatici, della prima.

**Lunghezza di una segnalazione**
- Confermato: 22 avvii automatici con 32.000 caratteri di controllo superano 8 MiB in JSON.
- Il motore conta la lunghezza senza scrivere il JSON. Oltre 4 MiB toglie indizi fino a 3 MiB, nell'ordine già usato per i troppi indizi; quelli che da soli superano 384 KiB restano solo se avanza posto. Programmi, file e azioni seguono gli indizi rimasti; il livello non scende.
- Un indizio resta sempre. Il più lungo che il raccoglitore può leggere, un valore del registro di 1 MiB, sta in circa 6 MiB insieme alla sua azione.

**Misure**, su un Mac in release, prima e dopo:
- Uso ordinario: 581.000 e 548.000 eventi al secondo; uno sospetto su 20: 210.000 e 202.000. Obiettivo 20.000.
- Archivio riempito di proposito: 227.000 e 125.000 eventi al secondo, perché ora ogni segnalazione si salva e un'altra si mette da parte; memoria massima 38,9 e 39,5 MB. Obiettivo 40 MB.
- Una segnalazione che cambia a ogni programma: 5.300 e 5.300 eventi al secondo.

## Passi

- [x] Fatti già noti e orologio indietro (punti 1 e 5)
- [x] Posto per `High` e uscita dalla memoria (punti 3 e 7)
- [x] Coda delle analisi e copie (punti 2 e 6)
- [x] Lunghezza di una segnalazione (punto 4)
- [x] Misure ripetute, controlli completi, consegna
