# Parte H: piano dell'esecuzione delle azioni

**Obiettivo:** `crates/tripwarden-actions`. Decide ordine, controlli ed esito delle azioni scelte dall'utente. Il sistema reale sta dietro il `trait System`.

**Come è fatto:**

- `plan`: dalle posizioni scelte ai passi, con i controlli.
- `run`: esecuzione, annullamento e passi rimasti a metà.

**Dipendenze:** `tripwarden-core`, `serde`. Nei test anche `serde_json`.

## Decisioni

**Piano**
- `plan(&Finding, posizioni, cartella Windows)`.
- Ordine: processi, file, avvii automatici, esclusioni, Defender.
- Una posizione inesistente rifiuta tutto il piano. Un'azione vietata esclude solo quel passo, con il motivo: su un PC infetto conviene eseguire il resto, e l'esito lo dice.
- Un `Plan` si ottiene solo da `plan`: `run` non può ricevere passi non controllati.
- Doppioni: stessa azione, ignorando maiuscole e minuscole nei percorsi. Il passo ricorda tutte le posizioni.

**Azioni vietate**
- *File:* servono fatti con la stessa impronta e una firma nota e diversa da `Microsoft`. Se due fatti sullo stesso file si contraddicono, vale il più prudente; anche un fatto senza impronta conta contro, mai a favore.
- *File di un sospettato:* rifiutato se quel contenuto è legato alla segnalazione solo tramite programmi `suspected`. Lo sciolgono `files` o un programma non sospettato con la stessa impronta (un fatto senza impronta non conta), oppure un indizio che nomina il percorso, perché gli indizi non hanno impronta.
- *Percorso:* dentro `Windows`, `lossy`, oppure scritto in un modo che potrebbe indicare `Windows` senza dirlo: `..`, barre doppie o rovesciate, prefissi `\\?\` e `\\.\`, condivisioni amministrative, punti o spazi finali, flussi (`:`), caratteri jolly o di controllo. In pratica passa solo un percorso assoluto semplice, su un disco o su una condivisione di rete ordinaria. I nomi corti come `NOME~1` sono accettati: `Windows` è già abbastanza breve da non averne uno, e rifiutarli permetterebbe a un programma di evitare la quarantena chiamandosi `a~1.exe`.
- *Processi:* 0 e 4; quelli critici in `Windows` e, con lo stesso criterio, i componenti che avviano o servono i programmi dell'utente (`explorer`, `dwm`, `conhost` e simili, motivo `SystemComponent`); questi nomi con percorso ambiguo o `lossy`; quelli di cui non si conosce il programma, perché non si può escludere che siano critici; quelli solo sospettati.
- La cartella `Windows` arriva da chi chiama. Se manca, è la radice di un disco o non è un percorso assoluto semplice su un disco, il piano è rifiutato.

**Esecuzione**
- Per ogni passo: `System::prepare` legge i dati per annullare senza modificare nulla, `record` registra l'inizio con quei dati, l'azione viene eseguita, `record` registra l'esito. Se `prepare` fallisce il passo non si esegue e l'errore è l'esito. Se l'inizio non si può registrare, il passo non si esegue.
- La cronologia passata a `undo` e `resume` è quella di una sola esecuzione: i numeri dei passi ripartono da zero a ogni piano.
- Dati per annullare oltre il limite dell'archivio (1 MB): la registrazione dell'inizio fallisce, quindi il passo non si esegue.
- Un'azione che restituisce un errore deve aver lasciato il sistema com'era.
- `AlreadyGone` conta come riuscito nell'esecuzione. Nell'annullamento è un errore: ciò che si voleva ripristinare non c'è più.

**Annullamento**
- Parte dalla cronologia, in ordine inverso, per tutti i passi o solo per quelli indicati.
- Un annullamento registrato come riuscito non si ripete; uno fallito o senza esito registrato si può ritentare.
- Un passo rimasto a metà si può annullare: `System::undo` deve accettare anche una modifica mai avvenuta o già annullata. `resume` lo elenca finché non ha un esito o non è stato annullato.
- Cronologia danneggiata, lettura prudente: senza l'inizio non ci sono dati e non si ripristina nulla; più inizi, valgono i primi dati; un annullamento riuscito resta tale; due azioni diverse con lo stesso numero, il passo è `Damaged` e non si tocca.
- `UndoReport::succeeded` accetta i passi saltati perché già annullati o senza nulla da ripristinare.

## Passo 1: piano e controlli

Ramo `actions-plan`.

- [x] Ordine, doppioni, piano vuoto, posizione inesistente
- [x] Azioni vietate costruite a mano
- [x] Controlli superati e PR aperta

## Passo 2: esecuzione e annullamento

Ramo `actions-run`, a partire dal passo 1.

- [x] Esecuzione: ogni passo che fallisce in ogni posizione, `record` che fallisce prima e dopo
- [x] Interruzione prima e dopo ogni passo, e `resume`
- [x] Annullamento: completo, parziale, ripetuto, fallito
- [x] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
