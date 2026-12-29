# Misure

Banco di prova: Windows 10 Pro 19045, 12 processori logici, SSD SATA, Microsoft Defender attivo. Le percentuali di CPU si riferiscono a **un** core logico. I comandi vanno eseguiti da amministratore.

## Raccolta completa

2026-12-27, commit 3046bd1, tutte le fonti attive, `record --facts`. Limiti: 1% di CPU, 60 MB, 2% di rallentamento. **Rispettati.**

| 30 minuti con il PC in uso | Solo processi | Raccolta completa |
|---|---:|---:|
| Eventi ricevuti | 11.524 | 8.580 |
| Persi | 0 | 0 |
| CPU | 0,20% | 0,62% |
| Memoria privata massima | 5,41 MB | 12,74 MB |

| Compilazione, 5 coppie | Mediana | Minimo | Massimo |
|---|---:|---:|---:|
| Senza raccolta | 18,36 s | 18,00 s | 21,45 s |
| Con raccolta | 18,65 s | 18,24 s | 18,95 s |

- Rallentamento **+1,60%**. È il caso peggiore: la raccolta riparte a ogni compilazione e ripete ogni volta l'esame iniziale, circa 5 s di CPU.
- In queste prove brevi risultano "persi" circa 150 eventi ciascuna. In una prova dedicata erano i file degli avvii automatici ancora in coda all'arresto; in 30 minuti sono zero. Qui la causa non è stata verificata di nuovo.
- L'esame iniziale si eviterà conservando i risultati tra un avvio e l'altro del servizio.

Le sezioni seguenti riguardano la prima versione, con i soli processi.

## Rallentamento delle compilazioni

Limite: 2%. Risultato: **+0,18%**, inferiore alla variazione tra una compilazione e l'altra.

`cargo xtask bench build --project <questo repository> --runs 5`, 2026-12-27, `record --facts`:

| | Mediana | Minimo | Massimo |
|---|---:|---:|---:|
| Senza raccolta | 18,59 s | 18,29 s | 18,82 s |
| Con raccolta | 18,62 s | 18,34 s | 18,93 s |

Eventi persi: 0. CPU della raccolta: mediana 1,27 s per compilazione.

## Consumo a riposo

Limite: 1% di CPU e 60 MB di memoria privata per la sola raccolta. Risultato: **0,20% e 5,4 MB**, con il PC in uso, quindi in condizioni peggiori del riposo.

`cargo xtask bench idle --minutes 30`, 2026-12-27, `record --facts`:

| Eventi ricevuti | Persi | CPU | Memoria privata massima | Avvii senza percorso | CPU totale del PC (mediana) |
|---:|---:|---:|---:|---:|---:|
| 11.524 | 0 | 0,20% | 5,41 MB | 0% | 13,5% |

Nelle prove da un minuto la CPU era tra il 2% e il 3%: quasi tutta serve a calcolare l'impronta dei programmi visti per la prima volta. Conviene quindi conservare i risultati anche tra un avvio e l'altro del servizio.

## Servizio completo a riposo

28 dicembre 2026, commit 4a4290b, versione ottimizzata, sola osservazione, senza regole YARA né elenchi di impronte. PC acceso con i programmi abituali, nessuna compilazione in corso. Secondo avvio, misura di 30 minuti a partire da 60 secondi dopo l'avvio.

| Misura | Risultato | Obiettivo |
|---|---|---|
| CPU media | 0,42% di un core | 1% |
| CPU, minuto peggiore | 1,20% di un core | |
| Memoria privata | 12,7 MB all'inizio, 18,6 MB alla fine | 60 MB |
| Eventi persi | 0 | 0 |
| Primo esame | 22 s la prima volta (250 file letti), 1 s dopo un riavvio (2 file letti) | |
| Arresto | 0,3-0,4 s | |

La memoria sale nei primi 12 minuti, poi quasi non cambia.

Prova di sei ore del 2026-12-28, a PC in uso, con compilazioni e test nell'ultima parte:

| Minuto | 1 | 10 | 30 | 60 | 120 | 180 | 240 | 292 | 293 | 360 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Memoria privata, MB | 13,5 | 16,5 | 19,3 | 20,8 | 24,8 | 26,9 | 28,2 | 29,1 | 33,6 | 34,9 |

- CPU media 0,73% di un core, minuto peggiore 12,29%. Il limite di 60 MB è rispettato.
- La crescita rallenta ma non si ferma, con uno scatto al minuto 293: che sia limitata non è dimostrato. Dopo questa versione le tabelle dei processi terminati sono state dimezzate: la prova va ripetuta.
- Al minuto 329 il servizio ha dichiarato di non proteggere più, per un registro di PowerShell creduto svuotato. Era pieno, e Windows ne elimina i record più vecchi a blocchi: letti in due momenti, il primo record e il numero dei record non corrispondevano. Corretto; i record persi una volta contano ora come eventi persi, non come raccolta guasta.

Prova di due ore del 2026-12-28, commit 4bf1514, con i limiti in byte del motore. PC in uso, compilazioni e lavori video di altri progetti soprattutto tra i minuti 87 e 105, senza regole YARA:

| Minuto | 1 | 10 | 30 | 60 | 80 | 100 | 110 | 120 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Memoria privata, MB | 14,6 | 16,3 | 18,5 | 19,9 | 20,5 | 28,6 | 29,0 | 31,5 |

- CPU media 0,57% di un core, minuto peggiore 4,40%, nessun evento perso. Arresto in 2 s.
- La memoria sale mentre altri programmi lavorano e resta ferma quando smettono (29,0 MB dal minuto 102 al 117). Che torni giù dopo una lunga calma si è visto solo nella prova del motore, non ancora nel servizio.
- **Troppe scritture sul disco:** 3.329 salvataggi e 37 riscritture del registro in due ore, circa 300 MB stimati. Quasi tutti per una sola segnalazione informativa con 100 processi, salvata per intero (94 KB) a ogni avvio dello stesso programma. Corretto con la richiesta 50.

Ripetuta il 2026-12-29, commit a9ce5a3, dopo la richiesta 50. PC in uso ma più calmo: compilazioni in 23 minuti su 120, senza regole YARA:

| Minuto | 1 | 24 | 48 | 72 | 96 | 112 | 120 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Memoria privata, MB | 14,1 | 16,8 | 18,1 | 17,7 | 21,9 | 22,3 | 27,2 |
| Scritti dall'avvio, MB | 0,0 | 0,7 | 1,2 | 1,9 | 2,8 | 3,5 | 7,2 |

- CPU media 0,42% di un core, minuto peggiore 1,25%, nessun evento perso. Arresto in 1 s.
- **Scritti 7,2 MB in due ore**, contati da Windows, contro i circa 300 stimati prima. Il confronto non è alla pari, perché l'attività sul PC era diversa. Negli ultimi 8 minuti, con una compilazione in corso, circa 0,5 MB al minuto: una segnalazione grande (fino a 89 KB) salvata per intero.
- La memoria è salita di 5 MB in quegli stessi 8 minuti. Il ritorno dopo una lunga calma resta da vedere nel servizio.

## Defender su richiesta

`MpCmdRun.exe -Scan -ScanType 3 -File <file> -DisableRemediation`, su un file EICAR composto al momento in una cartella **esclusa** da Defender:

| File | Codice di uscita | Durata |
|---|---:|---:|
| Pulito | 0 | 65 ms |
| EICAR, prima volta | 2 | 182 ms |
| EICAR, seconda volta | 2 | 60 ms |

- Le esclusioni sono ignorate e il file resta al suo posto: si può usare Defender come motore per un singolo file.
- Il nome della minaccia è nel testo stampato, riga `Threat`.
- Da verificare: se il codice 2 indichi anche altri errori. Il codice va quindi letto insieme al testo.

## Analisi con le regole YARA Forge

Pacchetto `core` del 2026-12-27, 5.091 regole, tutte valide. Programma `tripwarden-scan` di rilascio, 2026-12-27:

| Misura | Risultato |
|---|---:|
| Compilazione, una volta per aggiornamento | 2-3 s, 170 MB |
| File compilato | 8,1 MB |
| Avvio con la prima risposta | 0,65 s, 69 MB |
| Memoria privata massima durante l'analisi (limite 300 MB) | 126 MB |
| Durata per file: mediana, 99%, massima (limite 10 s) | 6 ms, 205 ms, 851 ms |
| Velocità | 41 MB/s |
| Programmi e librerie già installati con una corrispondenza | 0 su 2.096 |

- L'analizzatore si avvia solo quando serve e si chiude dopo 30 s: a riposo non pesa.
- Il campione viene da un solo PC. Che le regole scattino è verificato: sul testo delle regole stesse ne corrispondono 409.
- **Defender scambia le regole compilate per malware** (`Trojan:JS/Webshell`), perché contengono le stringhe cercate. Per questo il file è cifrato e il testo scaricato va passato a `--compile -` dallo standard input, senza salvarlo. Con il file cifrato Defender non ha segnalato nulla.

## Percorso dei programmi brevi

Con la sola sessione del kernel, il percorso mancava nel 75% degli avvii, sempre per programmi già terminati. Unendo la fonte `Microsoft-Windows-Kernel-Process`, su 60 s con 100 programmi lampo non è mancato mai.

## Scritture sul disco di una segnalazione che cambia spesso

Un programma che si avvia di continuo cambia ogni volta la sua segnalazione. Le versioni che aggiungono solo dettagli aspettano fino a un minuto (`tripwarden-service/src/pace.rs`). Prova sul Mac con `cargo test -p tripwarden-service --test writes -- --nocapture`: 3.000 avvii dello stesso programma in due ore; byte davvero scritti, riscritture del registro comprese. Dopo, ogni avvio ha una riga di comando diversa, che è il caso peggiore: le prime 16 mai viste non aspettano.

| Segnalazione | Prima | Dopo | Novità mandate, prima e dopo |
|---|---:|---:|---:|
| Informativa, 100 processi | 314,7 MB | 12,9 MB | 3.000, 136 |
| Da rivedere, 100 processi che finiscono | 613,6 MB | 12,5 MB | 6.000, 136 |

Su Windows: 7,2 MB in due ore di uso reale, nella prova del 2026-12-29 qui sopra.
