# Parte M: chiudere una segnalazione vista

**Obiettivo:** un amministratore chiude una segnalazione che ha visto, senza eseguire azioni, anche in «solo osservazione». Ciò che ha lasciato sul PC non viene più notificato; ciò che è nuovo sì.

**Dove:** `tripwarden-service`, `tripwarden-store`, `tripwarden-protocol`.

## Decisioni

**Richiesta e stato**
- `Request::Dismiss { finding, revision }`: solo amministratore, non tocca il PC. Revisione o segnalazione sbagliate sono rifiutate come da `RunActions`. Si può chiudere una segnalazione `Open` o `SetAside`; le altre danno `InvalidRequest`.
- Stato proprio, `Dismissed`: resta scritto che è stata chiusa senza eseguire azioni. `Resolved` continua a voler dire che le azioni sono state fatte.
- La risposta arriva solo con lo stato su disco. Se non si può scrivere, la segnalazione resta aperta. Una non ancora salvata dà `StorageFull`.
- `PROTOCOL_VERSION` 4. Il formato dell'archivio resta 1.

**Che cosa è ancora una novità** (`facts.rs`, `findings.rs`)
- Non lo è la stessa cosa rimasta lì, nella stessa esecuzione o dopo un riavvio, anche con le stesse azioni ancora proposte: le segnalazioni chiuse entrano tra quelle di confronto anche nella stessa esecuzione.
- Lo sono: un contenuto diverso o non confrontabile, una voce aggiunta di nuovo, un nuovo rilevamento, un livello più alto, un indizio su altro, un'azione mai proposta prima.
- Le azioni già proposte si ricordano anche quando una versione successiva non le propone.
- `Defender` spento di nuovo dopo essere stato riacceso è una novità. L'inventario salvato ricorda se era acceso (campo nuovo, facoltativo nella lettura), perché dopo un riavvio l'indizio è identico a quello di «ancora spento».
- Un file già messo in quarantena prima della chiusura non è tra le cose lasciate lì: se torna, è una novità. Lo dice la cronologia delle azioni.
- Una risoluzione successiva sulla stessa cosa vale più di una chiusura precedente.

## Passi

- [x] Richiesta, stato e versione del protocollo, con i test
- [x] Chiusura nel cuore del servizio: ruoli, modi, revisione, disco guasto, notifiche in attesa
- [x] Confronti: cosa resta noto e cosa è nuovo, nella stessa esecuzione e dopo un riavvio
- [x] `Defender` spento di nuovo, file in quarantena che torna, risoluzione successiva
- [x] Controlli rotti di proposito, uno alla volta: ognuno ha un test che se ne accorge
