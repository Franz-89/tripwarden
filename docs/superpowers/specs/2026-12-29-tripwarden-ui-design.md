# Tripwarden: progetto dell'interfaccia

Completa la sezione 10 del [progetto approvato](2026-12-27-tripwarden-design.md). Le scelte segnate **[Utente]** sono sue, le altre di chi costruisce.

## 1. Che cosa vede l'utente

- **Icona vicino all'orologio**, sempre attiva. Il colore dice lo stato: tutto bene, da controllare, rischio alto, servizio fermo.
- **Notifica** solo per il rischio alto. Un clic apre la finestra su quella segnalazione.
- **Finestra** che si apre solo quando serve. Chiusa, libera la memoria. **[Utente]**
- **Aspetto di RustTaskManager**: stessi colori, vetro, schede, misure, movimenti, tema chiaro e scuro. **[Utente]**

```
( Segnalazioni 1 │ Cronologia │ Quarantena )                       (⚙)
┌──────────────────────────────────────────────────────────────────┐
│ ● Tutto funziona                                [Controlla ora]  │
│   Solo osservazione: Tripwarden segnala e non tocca niente.      │
└──────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────┐
│ ● Rischio alto                                      oggi, 18:48  │
│   Un programma ha detto a Defender di ignorare i file .exe,      │
│   poi ha creato un avvio automatico.                             │
│   [Annulla e metti in quarantena]  [Dettagli]  [Ignora]          │
└──────────────────────────────────────────────────────────────────┘
      ( 1 da controllare · 13 informative · nessun evento perso )
```

- La scheda si apre sul posto con cronologia, indizi e dettagli tecnici.
- Le segnalazioni informative stanno in un gruppo chiuso, con il numero. Non spaventano e non si nascondono.
- Nessuna segnalazione: una riga che lo dice, senza promettere che il PC è pulito.
- **Impostazioni** dall'ingranaggio: tema, lingua, e le quattro del servizio (solo osservazione, regole YARA, impronte, registrazione degli script). Più i limiti dichiarati nella sezione 3 del progetto.

## 2. Approcci

| | Pro | Contro |
|---|---|---|
| **Basi grafiche di RustTaskManager, copiate e ridotte** | Aspetto identico, pochi MB, già provate, stesso autore e licenza | Codice da adattare; l'accessibilità va riscritta |
| `egui` | Meno codice | Aspetto diverso, più memoria |
| Pagina web in una finestra | Grafica libera | Oltre 100 MB; testo di un malware dentro una pagina web |

All'utente era stata proposta `egui`; ha chiesto l'aspetto di RustTaskManager, e la prima strada lo dà meglio. I vantaggi promessi restano: finestra separata, pochi MB, testo che resta testo.

## 3. Processi

Un solo programma, `tripwarden-ui.exe`, in tre modi:

| Modo | Privilegi | Vita |
|---|---|---|
| `--tray` | utente | sempre, uno per sessione; non crea la grafica |
| senza argomenti, o `--finding N` | utente | finché la finestra è aperta, una per sessione |
| `--decide ...` | amministratore, con la conferma di Windows | una decisione |

Le prime due parlano ciascuna con il servizio: due connessioni delle quattro concesse a un utente.

**Limiti:** icona sotto 10 MB di memoria privata e CPU nulla a riposo; finestra sotto 40 MB; nessun ridisegno quando non cambia niente.

## 4. Decisioni: chi conferma che cosa

La conferma di Windows mostra **quale programma** chiede il permesso, non **quale azione**. Un malware dell'utente può imitare la nostra finestra o avviare lo stesso programma con altri numeri. Perciò:

1. La finestra normale non esegue niente: avvia `--decide` con soli numeri e parole fisse (`act 12 7 1,2` = segnalazione, versione vista, azioni).
2. Il programma autorizzato **rilegge** la segnalazione dal servizio e mostra lui che cosa farà: percorsi veri e completi, "si trova davvero in" se c'è un collegamento, che cosa si può annullare. Se la versione è cambiata lo dice.
3. Il pulsante preselezionato è `Annulla`. Solo la conferma data lì invia la richiesta, con la versione appena mostrata.
4. Mostra l'esito e si chiude; la finestra normale si aggiorna dalle novità del servizio.

- `--decide` non accetta il nome della pipe, percorsi o testo, e si collega solo al servizio vero.
- La finestra lo avvia solo dalla propria cartella e solo se nessun utente normale può modificarla. Altrimenti (prove senza installazione) spiega perché i pulsanti sono spenti.
- In sola osservazione le azioni sono spente con la spiegazione; `Ignora` resta.

## 5. Testo che può venire da un malware

Nomi, percorsi, comandi, nomi di minacce. Tutto passa dalla funzione di pulizia di `tripwarden-explain` prima di essere disegnato, letto da uno screen reader o messo in una notifica: niente caratteri invisibili, di controllo o che invertono il testo, lunghezza limitata. Nessun testo diventa un collegamento. Nella conferma il percorso è pulito ma intero, su più righe, mai accorciato: un nome lungo non deve nascondere la fine.

## 6. Notifiche

- Il servizio non manda un messaggio "avvisa": l'icona guarda le novità, livello alto, una volta per segnalazione.
- All'avvio e dopo ogni riconnessione legge l'elenco, perché le novità non si ripetono. Se ci sono segnalazioni alte aperte già viste in quell'esecuzione non avvisa di nuovo; al primo avvio una sola notifica le riassume.
- Al massimo una notifica al minuto; le altre si sommano nella successiva.
- Servizio fermo o irraggiungibile per più di un minuto: icona grigia e una notifica sola.

## 7. Parti

| Crate | Contenuto | Chi |
|---|---|---|
| `tripwarden-view` | Stato dell'interfaccia, senza Windows: novità e risposte entrano, richieste ed effetti escono; testi pronti per ogni schermata, in italiano e inglese | Mac |
| `tripwarden-ui` | Grafica, finestra, icona, `--decide`, accessibilità | Windows |

Il contratto di `tripwarden-view` è in [seventh-round.md](../../handoff/seventh-round.md).

Da RustTaskManager si copiano `metrics`, `theme`, `gfx`, `gfx/glass`, il variant di UI Automation e l'icona; si adattano `window`, `chrome`, `single_instance`, il ponte di accessibilità. App, schermate, albero di accessibilità e testi sono nuovi. RustTaskManager non si modifica.

## 8. Aspetto

Valgono le tabelle di `docs/ui-design.md` di RustTaskManager. In più:

- Livelli: alto = `warning` (`#C42B1C` / `#FF99A4`), da controllare = ambra (`#9D5D00` / `#FFC45C`), informativo = `text secondary`. Il livello è sempre scritto, mai solo un colore.
- Il pulsante `Controlla ora` diventa l'avanzamento durante un controllo e dice quanto aspettare se è troppo presto.
- Le schede hanno altezza variabile, con scorrimento e barra.
- Uso completo da tastiera: `Tab` passa per ogni pulsante, `Invio` apre la scheda, `Esc` la chiude, `Ctrl+1..3` cambia scheda. Contrasto elevato e lettori di schermo come in RustTaskManager.

## 9. Prove

- Disegno su una superficie in memoria salvata come immagine, per ogni schermata, tema e DPI, senza finestra.
- Il modello con risposte inventate, su ogni sistema.
- Finestra vera con un servizio finto sulla pipe, poi con quello vero in sola osservazione.
- `--decide` con privilegi, installazione, avvio con Windows: nella macchina virtuale.

## 10. Fuori da questa parte

Riavvio dell'icona chiusa da un malware e avvio con Windows (installatore), richiesta all'AI (ultima), aggiornamenti del programma.
