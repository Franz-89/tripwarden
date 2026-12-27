# Parte E: piano dell'archivio

**Obiettivo:** `crates/tripwarden-store`. Conserva ciò che deve sopravvivere a un riavvio: segnalazioni, ultimo `id`, elementi ignorati, cronologia delle azioni, ultimo inventario.

**Come è fatto:**

- `line`: una riga con lunghezza e controllo d'integrità, scrittura e lettura.
- `record` e `index`: che cosa dicono le righe e che cosa resta in memoria.
- `file` e `open`: un file dell'archivio, apertura e recupero.
- `store` e `rewrite`: contenuto, limiti e riscrittura.

**Dipendenze:** `tripwarden-core`, `serde`, `serde_json`, `sha2`. Nei test anche `tempfile`.

## Decisioni

**File**
- **Un file per generazione**, `store-<numero>.log`: intestazione, istantanea, riga `complete`, poi il diario a cui si aggiunge soltanto. Istantanea e diario nello stesso file evitano di doverli tenere d'accordo dopo un'interruzione.
- **Riga:** `<lunghezza> <primi 8 byte di SHA-256 in esadecimale> <JSON>\n`. Il JSON non contiene mai un a capo, quindi dopo una riga rovinata si riparte dalla successiva.
- **Un'operazione, una riga:** dopo un'interruzione c'è tutta o non c'è. Gli effetti, come le segnalazioni sostituite, si ricavano rileggendo la riga.
- **Lunghezza massima di una riga:** 8 MiB, controllata prima di allocare. Una segnalazione più grande dà errore.
- **Apertura:** vale la generazione più alta con la riga `complete`; se nessuna l'ha, la più bassa, perché quella successiva era ancora in preparazione. Una generazione superata si elimina; se il sistema non lo permette, si riprova alla prossima apertura.
- **Riscrittura interrotta:** se il file scelto ha la riga `complete` e nessuna riga rovinata, un file più alto senza `complete` si elimina, anche rovinato. Fa eccezione quello usato dopo l'istantanea (righe con numeri diversi tra loro, o cronologia che il file scelto non ha): ha perso la riga `complete` dopo, e si conserva come `.damaged`.
- **Riga finale incompleta:** si toglie troncando il file, e si segnala. I contatori avanzati si riscrivono subito. **Riga rovinata altrove:** si salta e si segnala.
- **File senza nemmeno una riga leggibile**, più lungo di un'intestazione interrotta: non si tronca, diventa `.damaged` e si parte da un file nuovo.
- **Riparazione:** il nuovo segno sui contatori si scrive sopra la riga incompleta prima di tagliare il resto, così un disco pieno non fa perdere l'avanzamento.
- **Se il file scelto ha righe rovinate**, anche gli altri file si conservano come `.damaged`.
- **File con righe rovinate:** alla riscrittura non si elimina, diventa `store-<numero>.damaged`. Potrebbe contenere l'unica copia dei dati per annullare un'azione.
- **Ordine della riscrittura:** tutta l'istantanea, `sync_data`, poi la riga `complete` e di nuovo `sync_data`. Se la riscrittura fallisce, l'operazione che l'ha provocata resta salvata, il problema si segnala e si riprova dopo un altro MB.
- **Versione più recente** in una qualsiasi generazione: errore, nessun file modificato.

**Numeri che non si ripetono**
- Ogni riga riporta l'ultimo numero di revisione e l'ultimo `id` usati. Una riga valida basta quindi a recuperarli.
- La **revisione** viene da un contatore unico per tutto l'archivio: cresce a ogni modifica e non indica mai due contenuti diversi.
- Se si perde del testo, i due contatori avanzano del numero di byte persi: ogni riga persa ne occupava almeno uno. Così un `id` scritto in una riga rovinata non viene riassegnato.

**Memoria**
- Obiettivo del progetto: meno di 100 MB in tutto. In memoria sta solo un indice: `id`, revisione, stato, ora, posizione nel file. Segnalazioni e dati per annullare si leggono dal disco quando servono, verificando di nuovo la riga.

**Contenuto**
- Stati: aperta, risolta, ignorata, sostituita. Una segnalazione aggiornata dal motore dopo la chiusura torna aperta, salvo che sia ignorata e non abbia più azioni.
- Limiti: 2.000 segnalazioni. Quando serve posto si toglie la più vecchia chiusa; se sono tutte aperte, errore. Le chiuse da più di 90 giorni si tolgono alla riscrittura e all'apertura.
- Le segnalazioni che ne sostituiscono altre danno un numero di revisione anche a quelle sostituite.
- Cronologia: ogni voce indica esecuzione, passo, segnalazione, azione, ora ed evento. I dati per annullare si registrano all'inizio del passo, prima di cambiare qualcosa: il passo è annullabile da subito, anche se rimasto a metà, e smette con `AlreadyGone`, con un fallimento o con un annullamento riuscito. Se un passo si riavvia valgono i primi dati. I passi annullabili non si tolgono mai; gli altri dopo 90 giorni. Dati troppo grandi fanno rifiutare l'inizio. Limite di 10.000 passi, oltre il quale è errore: si rifiuta solo l'inizio di un passo nuovo, mai un esito. Al massimo 32 voci per passo prima di rifiutare un altro annullamento.
- Al massimo 1.000 elementi ignorati.
- Inventario: se ne conserva uno solo, l'ultimo.
- L'ora arriva sempre da chi chiama.

**Salvataggio**
- `flush` esegue `sync_data`. La cronologia di un'azione lo esegue sempre da sola prima di rispondere.
- Dopo un errore di scrittura il file torna alla lunghezza precedente; se non è possibile, l'archivio rifiuta altre scritture finché non si riapre.
- Dopo un `sync_data` fallito sul file in uso non si scrive più e `flush` non riesce fino alla riapertura: un secondo tentativo potrebbe riuscire anche se i dati sono andati persi.

## Passo 1: file e recupero

Ramo `store-file`.

- [x] Riga: scrittura, lettura, limite, danni
- [x] Intestazione con versione, creazione, file vuoto, versione più recente
- [x] Recupero: riga finale incompleta, riga rovinata nel mezzo, più generazioni
- [x] Controlli superati e PR aperta

## Passo 2: contenuto

Ramo `store-content`, a partire dal passo 1.

- [x] Segnalazioni: revisione, stati, sostituzioni, lettura a pagine
- [x] Ultimo `id`, anche dopo danni ed eliminazioni
- [x] Elementi ignorati e inventario
- [x] Cronologia delle azioni e dati per annullare
- [x] Limiti: 2.000 segnalazioni, 90 giorni, archivio pieno
- [x] Controlli superati e PR aperta

## Passo 3: riscrittura e interruzioni

Ramo `store-snapshot`, a partire dal passo 2.

- [x] Riscrittura oltre 8 MB di diario e passaggio al file nuovo
- [x] Interruzione a ogni byte dell'ultima operazione, compresa la riscrittura
- [x] Disco pieno in ogni punto
- [x] Memoria e tempi misurati con 2.000 segnalazioni
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
