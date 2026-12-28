# Parte N: una valanga di segnalazioni è essa stessa una minaccia

**Obiettivo:** chi riempie il PC di programmi, file o avvii automatici innocui non può nascondere né far perdere quello vero. In più, le correzioni minori elencate con questo punto.

**Dove:** `tripwarden-service`, `tripwarden-store`; un identificativo di regola e un soggetto in `tripwarden-core`, con il testo in `tripwarden-explain`.

## Decisioni

**La valanga** (`flood.rs`)
- Una sola segnalazione `High`, regola `findings-flood`, sempre con numero 0. Il motore conta da 1, quindi i numeri non si scontrano mai, nemmeno dopo un riavvio.
- Scatta quando si mette da parte una segnalazione cambiata da meno di 7 giorni: vuol dire che tutti i 1.500 posti sono stati presi nel frattempo, cioè più di 200 al giorno. Basta la prima, quindi non si può nascondere una segnalazione recente fermandosi in tempo.
- Scatta anche con 100 messe da parte in un giorno, per quelle vecchie spinte fuori tutte insieme. A metà di quel ritmo ognuna resta aperta un mese.
- Scatta quando una segnalazione da vedere non trova posto, a qualunque ritmo: da lì in poi un riavvio la perderebbe.
- Il ritmo si ricava da ciò che l'archivio contiene già (quando ogni segnalazione è stata messa da parte): un riavvio non lo azzera.
- Si aggiorna al massimo una volta al minuto. Se l'utente l'ha chiusa conta solo ciò che accade dopo. Se è aperta da un giorno senza novità, si notifica di nuovo.
- Cita fino a 10 programmi, quelli presenti in più segnalazioni, contandone 20 alla volta: un programma presente in più di una su 20 non sfugge.
- Ha un posto suo nell'archivio e in memoria. Nessun elemento ignorato la può coprire.

**Notifiche**
- Mettere da parte non annulla la notifica. Ciò che aspetta di essere notificato si scrive nell'archivio, quindi un riavvio non lo perde. Se la segnalazione da nominare non c'è più, si nomina quella sulla valanga.

**Ordine di eliminazione:** prima ciò che l'utente ha deciso o che è stato sostituito, poi ciò che è stato messo da parte; in ogni gruppo, dalla più vecchia.

**Coda delle analisi**
- Le segnalazioni con file scartati si ricordano per numero. Quando metà della coda è libera, una volta al secondo se ne rileggono al massimo 100 e 4 MB: prima le aperte, poi quelle messe da parte, dal livello più alto.
- Un limite unico di 4 MB per la coda e per i file ricordati, contato e non stimato.

**File tornati dopo una quarantena**
- L'archivio ricorda in memoria quali file ha spostato ogni passo: nessuna lettura dal disco.
- Un file spostato dopo l'indizio non è più noto a nessuna segnalazione chiusa con `Dismiss`, anche se l'esito è sconosciuto. L'indizio di allora, se torna uguale, non è una novità.

**Formato dell'archivio 2:** un archivio di versione 1 si riscrive all'apertura. Se manca lo spazio si continua con quello vecchio e si riprova.

**Defender (punto 6):** confermato, e succedeva anche senza riavvio: spegnerlo una seconda volta è un fatto nuovo.

**Disco che non conferma (punto 11):** ciò che l'utente ha deciso si scrive come i passi delle azioni, confermato o ritirato.

## Passi

- [x] Formato 2 dell'archivio (punto 7)
- [x] La valanga, le notifiche e le decisioni dell'utente (punti 1 e 5)
- [x] Coda delle analisi, copie e memoria (punti 2, 3 e 4)
- [x] File messi in quarantena dopo la chiusura (punti 8 e 12)
- [x] Defender, azione nuova, segnalazioni riunite (punti 6, 9 e 10)
- [x] Disco che non conferma (punto 11)
- [x] Misure ripetute, controlli completi, consegna

## Misure

Su un Mac in release, prima e dopo, due esecuzioni alternate. Obiettivi: 20.000 eventi al secondo e 40 MB.

| Prova | Prima | Dopo |
|---|---|---|
| Uso ordinario | 466.000–577.000 | 492.000–593.000 |
| Uno sospetto su 20 | 189.000–201.000 | 196.000–210.000 |
| Archivio riempito di proposito | 114.000–126.000 | 94.000–103.000 |
| Una segnalazione che cambia a ogni programma | 4.800–4.900 | 4.900–5.200 |
| Memoria massima | 39,5 MB | 39,5 MB |
| Coda: 1.000 file con 100 copie, percorsi di 100 caratteri | 28,2 MB | 4,1 MB |
| Lo stesso con percorsi di 1.000 caratteri | 199,8 MB | 4,1 MB |
