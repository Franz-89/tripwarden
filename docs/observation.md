# Osservazione su un PC reale

Ogni prova registra gli eventi con `tripwarden record --facts` e li valuta con `tripwarden evaluate`. Le registrazioni restano sul PC: contengono percorsi e comandi.

## 2026-12-27: 30 minuti, PC di sviluppo in uso

10.268 eventi, 4.946 programmi avviati, 338 avvii automatici, nessun evento perso segnalato dalle fonti.

| Livello | Segnalazioni | Origine | Valutazione |
|---|---:|---|---|
| High | 1 | Defender ha rilevato più volte il file di prova EICAR | Corretta: lo avevano creato i test |
| Review | 1 | Un'attività pianificata dell'utente avvia uno script `.cmd` | Prevista: uno script non si può firmare. Si ignora una volta |
| Review | 1 | Uno strumento di sviluppo firmato avvia PowerShell con `-EncodedCommand` | **Falso allarme**: regola precisata |
| Info | 4 | 2 esclusioni ristrette di Defender, 2 programmi non firmati in cartelle insolite | Corrette, senza avviso |

**Modifica:** la sola codifica, quando chi avvia PowerShell è un programma con firma `Trusted`, diventa un indizio debole. Il testo decodificato arriva comunque con `ScriptBlock` e, se scarica ed esegue, resta medio.

**Dopo la modifica**, sulla stessa registrazione: 1 High, 1 Review, 5 Info. Il falso allarme è diventato un'informazione.
