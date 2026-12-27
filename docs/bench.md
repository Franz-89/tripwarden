# Misure

Banco di prova: Windows 10 Pro 19045, 12 processori logici, SSD SATA, Microsoft Defender attivo. Le percentuali di CPU si riferiscono a **un** core logico. I comandi vanno eseguiti da amministratore.

## Rallentamento delle compilazioni

Limite: 2%. Risultato: **+0,18%**, inferiore alla variazione tra una compilazione e l'altra.

`cargo xtask bench build --project <questo repository> --runs 5`, 2026-12-27, `record --facts`:

| | Mediana | Minimo | Massimo |
|---|---:|---:|---:|
| Senza raccolta | 18,59 s | 18,29 s | 18,82 s |
| Con raccolta | 18,62 s | 18,34 s | 18,93 s |

Eventi persi: 0. CPU della raccolta: mediana 1,27 s per compilazione.

## Consumo a riposo

Limite: 1% di CPU e 60 MB di memoria privata per la sola raccolta. Misura da 30 minuti da eseguire.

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

## Percorso dei programmi brevi

Con la sola sessione del kernel, il percorso mancava nel 75% degli avvii, sempre per programmi già terminati. Unendo la fonte `Microsoft-Windows-Kernel-Process`, su 60 s con 100 programmi lampo non è mancato mai.
