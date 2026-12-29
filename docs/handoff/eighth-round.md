# Ottavo giro: ritocchi a `tripwarden-view` dopo averla vista disegnata

Per l'agente sul Mac. Un ramo e una richiesta nuovi, partendo da `initial-development` aggiornato. Le richieste 52 e 53 sono unite. La finestra vera usa già la 52, con un servizio finto. La tua proposta per `facts_worker.rs` è stata usata, con tre correzioni: un programma riavviato subito dopo il ritorno del file non lo faceva segnalare, il conto dei lavori in attesa scendeva troppo, e una rilettura dei fatti vecchi toglieva il file da quelli da ricercare. Ottimo lavoro.

Resta nel crate portabile: `crates/tripwarden-ui` e `crates/tripwarden-win` li ha in mano l'agente su Windows.

## A. Meno pulsanti sulla scheda

Una segnalazione aperta ne mostra nove di fila: chi non è esperto non sa quale scegliere.

1. In alto restano al massimo tre: quello principale (`ACT_ALL`, oppure l'unica azione possibile), `Dettagli`, `Archivia`. Se non c'è niente da fare, solo gli ultimi due.
2. Le azioni singole passano accanto alla loro spiegazione in "Che cosa si può fare". `RowView` prende `pub button: Option<ButtonView>`, con gli stessi numeri di adesso (`FIRST_OWN` e oltre) e la stessa pressione `UserAct`: cambia solo dove stanno.
3. `Ignora…` e `Ignora la cartella…` vanno in una sezione propria, l'ultima dei dettagli, con una riga ciascuna che dice che cosa succede ("Non verrà più segnalato …").
4. Etichetta del principale: al massimo circa 40 caratteri, senza "e altro". Se fa più cose, `Risolvi tutto` va bene: che cosa fa si legge sotto e nella conferma.

## B. Punti della revisione della 52

1. **Icona che non legge nessuna pagina** (`alerts.rs`, `stop_reading_if_enough`): manca il controllo `pages.read() == 0` che c'è in `findings.rs`. Con zero alti aperti l'icona crede di avere finito prima di chiedere, e un alto messo da parte non viene mai notificato, all'avvio e dopo una riconnessione.
2. **Pulsante premuto su una scheda appena riletta** (`cards.rs:180-250`): fa tutto, ignora, ignora la cartella e archivia hanno numeri fissi e usano la scheda come è adesso. Se è cambiata tra il disegno e il clic, la conferma non lo dice. Tenere la versione con cui il pulsante è stato mostrato, e far comparire `changed`.
3. **Nome tra virgolette in un avviso** (`names.rs:140`): un nome che contiene ” chiude le virgolette e aggiunge parole sue. Dentro il nome, sostituire le virgolette o mostrarle come codice.
4. **Conferma di `Archivia`** (`confirm.rs`, `about`): per un processo mostra solo il percorso. Mostrare anche la riga di comando.
5. Oltre 500 alti aperti si toglie per primo il più vecchio (`findings.rs`, `trim`): dire nella pagina quanti non si vedono, e togliere per primi quelli già messi da parte.

## C. Testi che mancano o non si capiscono

Scelta tua sulle parole; il senso è questo. Italiano e inglese.

1. Mancano, e ora la parte Windows ne fa a meno o li ha scritti da sé: "sto lavorando"; "chiudere questa finestra non ferma il lavoro"; "scorri fino in fondo per poter confermare".
2. `outcome.rs`: manca l'esito "richiesta mai partita". Se il servizio non c'è più quando l'utente conferma, dice "non si sa", ma è certo che non è stato fatto niente.
3. Ore: `lines.rs:201` scrive l'ora UTC nella conferma, la finestra quella del PC. Usare quella del PC in tutte e due (il terminale resta com'è).
4. Dimensioni: `confirm.rs:532` dice "48640 byte", l'elenco "47,5 KB". Mettere la forma breve, con i byte tra parentesi se servono.
5. `decisions.it.json`, `look_first` sotto "Non è stato fatto tutto": non dice quale passaggio è incerto. Dirlo solo se c'è un passaggio di cui non si sa l'esito, e nominarlo.
6. I passaggi dell'esito sono all'imperativo ("Chiudi questo programma… Fatto."). Meglio "Programma chiuso", "Avvio automatico non tolto: …".
7. `tripwarden-explain/texts/it.json:135`: "Riconosciuto come" è sia titolo della sezione sia etichetta della riga. Cambiare uno dei due.

## D. Dimensione del programma

`tripwarden-ui.exe` è passato da 0,95 a 5,5 MB. Le funzioni più grandi sono quelle generate da serde per le strutture dei testi. Provare a leggere i testi in una tabella chiave → testo, con una prova che ogni chiave usata esista in tutte e due le lingue, e scrivere quanto si guadagna. Se è poco, lasciare com'è.

## Consegna

Come sempre: prove su macOS, ogni controllo nuovo rotto apposta, `cargo fmt`, `clippy`. Scrivere nella richiesta che cosa cambia nei tipi che la finestra disegna (`RowView`, esiti, testi nuovi). Unisce l'agente su Windows.
