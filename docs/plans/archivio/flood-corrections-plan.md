# Correzioni a ondate, riaperture e archivi vecchi

Correzioni trovate dalla revisione su notifiche, segnalazioni, archivio e coda delle analisi.

## Decisioni

- Quando la segnalazione dell'ondata aspetta, la notifica nomina lei e conta le altre.
- Una segnalazione chiusa come risolta che torna con un'azione non proposta prima è notificata, come una chiusa a mano.
- Un archivio versione 1 non convertito è solo letto: nessuna scrittura. Il servizio tiene tutto in memoria come con il disco pieno, segnala che il salvataggio non funziona e riprova la conversione ogni dieci secondi.
- Per i file chiesti da più segnalazioni non si tiene un elenco per file: quando uno di questi esce dalla coda si rileggono le segnalazioni aperte e messe da parte, poche alla volta.
- "Notificato" significa emesso dal servizio, non ricevuto: da decidere insieme all'interfaccia.

## Passi

- [x] Segnalazione dell'ondata nominata nella notifica
- [x] Segnalazione risolta che torna con un'azione nuova
- [x] Archivio versione 1 solo letto finché non è convertito
- [x] File chiesto da più segnalazioni e uscito dalla coda
- [x] Controlli completi e misure di velocità e memoria
