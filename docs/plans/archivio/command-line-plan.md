# Riga di comando

Contesto: l'utente vuole usare Tripwarden anche da script e terminale: JSON con codici di uscita chiari, `watch`, aiuto per ogni comando e poi `scan`. Questa parte fa tutto tranne `scan`, in un crate portabile; il collegamento in `tripwarden` è descritto in `docs/handoff/command-line.md`.

Decisioni:

- Il JSON ha tipi propri, scritti a mano: un campo nuovo del protocollo o del core non compare da solo.
- Codici: 0 fatto, 1 fallito e 2 serve l'amministratore come oggi; 3 uso sbagliato, 4 servizio non raggiungibile, 5 rifiutato allo stato attuale, 6 trovato qualcosa, 7 controllo incompleto.
- Il controllo incompleto ha un codice suo: chi scrive uno script deve distinguerlo da un comando fallito.
- Le segnalazioni messe da parte per mancanza di spazio contano come aperte: una folla non deve nasconderne una.
- `watch` dà a ogni livello la sua quota di righe, e non ricorda quelle che salta.

## Passi

- [x] Tipi di uscita, codici di uscita e comandi in JSON
- [x] `watch`
- [x] Aiuto
- [x] Documenti
