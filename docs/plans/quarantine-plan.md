# Parte G: piano del formato della quarantena

**Obiettivo:** `crates/tripwarden-quarantine`. Un contenitore che non si può eseguire e da cui il file originale torna identico.

**Come è fatto:**

- `format`: intestazione, metadati e limiti.
- `seal`: dal file al contenitore.
- `open`: dal contenitore al file, e lettura dei soli metadati.

**Dipendenze:** `tripwarden-core`, `serde`, `serde_json`, `sha2`, `chacha20`.

## Formato

Numeri in little endian.

| Parte | Contenuto |
|---|---|
| Intestazione | Numero magico (8 byte), versione, lunghezza dei metadati, lunghezza del contenuto cifrato, chiave (32 byte) |
| Metadati | JSON in chiaro |
| Controllo iniziale | SHA-256 di intestazione e metadati |
| Contenuto | File originale, poi i flussi alternativi uno dopo l'altro, tutto cifrato con ChaCha20 |
| Controllo finale | SHA-256 di tutto ciò che precede |

## Decisioni

- **La cifratura non protegge un segreto:** la chiave è nell'intestazione. Serve solo a rendere il contenuto inerte. Va scritto nella documentazione del crate.
- **Contenuto dei flussi alternativi:** cifrato insieme al file. I metadati in chiaro ne riportano nome e lunghezza: anche un flusso può contenere un programma malevolo, che in chiaro farebbe scattare Defender.
- **Date:** valori di Windows a 64 bit, in unità di 100 nanosecondi. I millisecondi di `Timestamp` non basterebbero a ripristinarle identiche.
- **Due controlli:** quello iniziale permette di fidarsi dei metadati, e di elencarli, senza leggere tutto il file. Quello finale riconosce ogni byte cambiato o mancante. Riconoscono i danni, non una modifica voluta: la cartella deve essere scrivibile solo dal servizio.
- **Lunghezze** controllate prima di allocare: metadati 1 MiB, permessi 64 KB, flussi 1 MB in tutto e al massimo 1.000, file 4 GB.
- **`seal`** legge esattamente la dimensione dichiarata: un byte in meno, uno in più o un'impronta diversa significano che il file è cambiato. In caso di errore il contenitore scritto a metà non è valido e chi chiama lo elimina.
- **`open`** scrive mentre legge, a blocchi di 64 KB, e dichiara riuscito solo alla fine. Chi chiama scrive in un file provvisorio e gli dà il nome vero solo dopo l'esito positivo.
- **Percorso con caratteri persi:** rifiutato, perché non si saprebbe dove ripristinare.
- Byte in più dopo la fine: errore.

## Passo 1: formato e scrittura

Ramo `quarantine-seal`.

- [x] Intestazione, metadati e limiti
- [x] `seal`: impronta ricalcolata, file che cambia durante la lettura, file vuoto
- [x] Lettura dei soli metadati
- [x] EICAR composto al momento: non compare nel contenitore, né dal file né da un flusso
- [ ] Controlli superati e PR aperta

## Passo 2: ripristino

Ramo `quarantine-open`, a partire dal passo 1.

- [ ] `open`: contenuto, flussi e metadati identici
- [ ] Un byte cambiato in ogni zona, contenitore troncato in ogni punto, byte in più
- [ ] Metadati enormi e lunghezze false
- [ ] Memoria costante e velocità misurate con un file grande
- [ ] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
