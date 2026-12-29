# Sesto giro: correzioni alle richieste 38-42

Le richieste dalla 37 alla 42 sono unite in `initial-development`, con il protocollo alla versione 11. Questa è la lista di ciò che ha trovato la revisione, fatta leggendo il codice. Riproduci ogni difetto con un test prima di correggerlo; se uno non è vero, scrivi perché.

Restano valide le regole dei giri precedenti. In più:

- **Le richieste le unisce il primo agente**, dopo le prove su Windows.
- `crates/tripwarden` e `crates/tripwarden-win` restano al primo agente, che collega la riga di comando, la scansione e la lettura delle nuove posizioni.
- Una richiesta per argomento, non impilate quando si può: se una si ferma, le altre vanno avanti.
- Prima di aggiungere funzioni nuove, finisci questa lista.

## A. Scansione su richiesta (41) — fatto con la richiesta 44

1. **Alta. Due file diversi condividono una lettura.** L'uguaglianza di `WinPath` ignora maiuscole e altre differenze che per NTFS contano (`ſetup.exe` e `setup.exe`, cartelle che distinguono le maiuscole): il malware riceve la risposta del file pulito. Unire le richieste, e abbinare il risultato, solo quando il testo del percorso è identico. Lo stesso per la tabella con il numero della segnalazione.
2. Il risultato di una lettura non chiesta (un file riprovato dopo la pausa dell'analizzatore), o di una scaduta, può rispondere a una richiesta successiva. `Output::Analyze` deve dire se la lettura è stata chiesta e portare un numero, che torna con il risultato.
3. Un risultato senza nulla di una lettura chiesta non arriva mai alle regole, nemmeno in ritardo.
4. Rifiutare punti e spazi in fondo a ogni parte del percorso, e i nomi di dispositivo con estensione o cifre in apice (`NUL.txt`, `COM¹`, `CONIN$`). I nomi brevi li risolve chi ospita il servizio.
5. `hash_lists` è vero solo se una lista c'era ed è stata consultata per quel file. Se il file cambia tra l'impronta e l'analisi, ciò che la lista aveva detto non si perde.
6. I cinque minuti contano da quando la lettura può cominciare, non dalla richiesta, con un limite più lungo per l'attesa in coda.

## B. Riga di comando (38 e 42) — fatto con la richiesta 46

1. **Alta.** Il tipo di una cartella si controlla quando si elenca il padre, ma si apre molto dopo: ricontrollare subito prima di elencarla.
2. **Alta.** Il testo di `scan` si può falsificare con molti spazi o caratteri invisibili: usare una sola funzione, quella di `commands.rs` (`shown`), spostata nella libreria.
3. **Alta.** Limite di file o di cartelle raggiunto: codice 7 anche senza `--fail-on`.
4. **Alta.** Un file indicato per nome che non si è potuto esaminare: codice 1, come dice il documento.
5. `--fail-on found` con zero file esaminati: 7.
6. Accettare `--`; `watch` si ferma quando non può più scrivere; un elenco troncato termina con 7; ciò che è stato trovato vale più di un errore successivo; un errore interno su un file non ferma la scansione.
7. Oltre il limite di righe, in `watch`, una segnalazione alta non si perde: si dice appena c'è posto.
8. `Tree` deve poter dire che una cartella è in rete: chi ospita lo sa.
9. Togliere ciò che non serve: `RandomState` e l'insieme delle cartelle visitate se basta un contatore, `LinkError::Interrupted`.
10. Una copia sola nella libreria di `follow`, `sentence`, della riga di una segnalazione e delle date (oggi in tre posti: meglio in `tripwarden-core`), così il primo agente può toglierle dal programma.
11. La libreria ora è collegata al programma (tranne `scan`), quindi `follow`, `sentence` e `shown` si spostano con il primo agente: tu prepara la versione nella libreria, lui toglie la copia. Dal collegamento restano: `help --help` deve mostrare l'aiuto; `undo` non deve dire "non esiste" quando la cronologia è troncata; una variante di `LinkError` per la pipe che non è del servizio, oggi indistinguibile da un rifiuto; in `watch`, "almeno N" file da analizzare.

## C. Nuove posizioni nel servizio (39 e 40) — fatto con la richiesta 45

1. **Alta.** L'impronta del contenuto in `findings.rs` non comprende `proxy_programs`: un proxy messo o tolto dopo non arriva alla segnalazione salvata. Comprenderlo, e verificare che accendere e spegnere il proxy non faccia fallire di continuo le azioni dell'utente come "cambiate".
2. **Alta.** 1.000 righe `hosts` finte riempiono la tabella e quella vera non risulta aggiunta. Per `hosts` serve un limite in byte, e chi non si è più visto lascia il posto.
3. `pwsh.exe` divide le virgolette doppie come il C di Microsoft, non come Windows: aggiungere quella lettura. Prova: `pwsh.exe -ConfigurationName x\""a"" b\\" -w hidden -enc AAAA`.
4. `seen` va azzerato dopo ogni elenco: al secondo, nella stessa esecuzione, ciò che è sparito non viene dimenticato.
5. Un proxy tornato mentre il servizio era spento, il cui programma parte dopo, resta muto: "aggiunto dall'ultima esecuzione" deve valere per tutta l'esecuzione.
6. Alla rimozione di un proxy, aggiornare le segnalazioni sul programma che la tabella ricordava, non su quello dell'evento.
7. 64 elenchi mai tolti: far posto a scapito di quello visto meno di recente. La stessa estensione in due profili con indirizzi diversi non deve risultare aggiunta a ogni avvio.
8. "Già giudicato" va per contenuto, non per percorso.
9. Il contatore di `hosts` trattenuto si azzera con una sola lettura riuscita: servono alcuni minuti di letture riuscite.

## D. Memoria (sezione V del quinto giro)

Misurato su un PC che compila: una copia che contava i propri byte ne aveva 9 MB in uso su 21 occupati; nella misura lunga, arrivata a 51 MB in due ore e mai scesa, lo spazio è tutto nello heap del processo, con un blocco unico da 9 MB. È compatibile con tabelle cresciute e mai ristrette, ma quale tabella sia non è stato misurato. Il limite in byte serve, ma **le tabelle devono anche restituire lo spazio** quando si svuotano (per esempio quando ne usano meno di un quarto, al massimo una volta al minuto). Misurare con migliaia di processi in pochi minuti, poi dieci minuti di calma: la memoria deve tornare vicina a prima.

## E. Correzioni alla richiesta 43, prima di unirla

Su Windows passa tutto (977 test, velocità e carico in regola). Non è unita per la scelta di che cosa dimenticare. Continua sullo stesso ramo.

1. **Critica. `engine/memory.rs:246-257`: le segnalazioni aperte sopra 16 KB si chiudono per prime**, senza guardare livello ed età. Un attacco in più fasi produce proprio la segnalazione lunga. Circa 1.100 valori `Run` da 7 KB, che ogni utente può scrivere, la fanno chiudere: le fasi dopo aprono segnalazioni separate e non arrivano mai al livello alto. Prima il livello più basso; mai quelle toccate dentro `CLUE_WINDOW`; la lunghezza solo a parità di livello, oppure accorciare invece di chiudere.
2. **Alta. `memory.rs:197-216`, `258-270`: "prima le lunghe" vale più dell'età.** Con circa 9.000 voci corte, una voce di avvio nuova e lunga esce nello stesso evento in cui entra, prima che arrivino i dati del suo file, e `autostart-unsigned` non scatta. Non togliere ciò che è entrato da poco o aspetta ancora i dati del file. La soglia di 1.024 byte è superata anche da voci normali: contare il testo, con una soglia più alta. Prova: molte voci corte, poi una vera e lunga.
3. **Alta. `engine.rs:2325-2332`: `is_needed` non guarda `member_files`.** Il file di un programma in una segnalazione perde il risultato dell'analisi. Tenerlo, e togliere per ultimi i file con un risultato positivo.
4. La sezione D: le tabelle restituiscono lo spazio. Punto adatto: la fine di `sweep`, al massimo una volta al minuto, per le tabelle con più di 1.024 posti usate per meno di un quarto.
5. `memory.rs:346-369`: lo stesso difetto per i processi appena finiti con un percorso lungo, i cui dati arrivano dopo. Tenerli per `FACTS_DELAY`.
6. `memory.rs:317`: una riga già accorciata è lunga 259 byte e viene ripresa a ogni giro. `engine.rs:2387-2389`: `clear()` tiene lo spazio delle liste nelle voci dormienti.
7. `tests/memory.rs` dura un minuto in debug: ridurlo, per esempio con limiti più piccoli passati dal test.

Regola generale per ogni limite: **chi riempie una tabella non deve poter scegliere che cosa esce.** Per ognuno serve una prova con un'inondazione di voci finte e una vera, arrivata prima, durante e dopo.

## F. Dopo le richieste 44, 45 e 46 — fatto con la richiesta 47

Unite e provate su Windows. `scan` ora è collegato al programma e la lettura delle nuove posizioni è pubblicata. Restano, nei crate del secondo agente:

1. **Alta, nelle regole.** Un proxy maligno A lascia la porta a un secondo programma B non firmato: `evaluate_proxies` in `engine/configured.rs` chiama `drop_clues` guardando solo l'impostazione, l'indizio di A è sostituito da quello di B e le azioni su A possono sparire dalla segnalazione salvata. Togliere il vecchio indizio solo quando nomina lo stesso programma.
2. **`Reading::requested()`** in `tripwarden-service`: oggi chi ospita il servizio capisce dal percorso se una lettura è stata chiesta, e può sbagliare.
3. **Annullare una richiesta** quando chi l'ha fatta non c'è più: dopo otto Ctrl+C durante una lettura lenta, le successive ricevono `Busy` finché la coda non si svuota. Serve una funzione del core; la chiama il primo agente.
4. **Il percorso letto davvero** nella risposta di `ScanFile`, quando è diverso da quello chiesto.
5. Esportare `MAX_ASKED`, `READING_PATIENCE` e `QUEUE_PATIENCE`: il programma ne tiene una copia.
6. `tripwarden-cli/src/scan.rs:495` dice che una fonte "non era attiva", ma il campo ora dice se è stata usata. `watch.rs:385`: oltre 20.000 segnalazioni alte in attesa si perde la più vecchia; tenere le prime.

## G. Seconda revisione della richiesta 43 (3d73fee) — fatto, la 43 è unita

L'ordine nuovo è quello giusto e lo spazio torna indietro: la sezione E è quasi chiusa. **Non è ancora unita** per questi punti, trovati leggendo il codice. Continua sullo stesso ramo; prima un test che fallisce per ciascuno. I percorsi sono in `crates/tripwarden-rules/src`.

Prima di unire:

1. **Alta. Una segnalazione può non nascere.** In `engine.rs:442-450` `sweep()` viene prima di `report()`, e `close_group` toglie l'id da `dirty`. Con 2.000 segnalazioni recenti fatte da programmi, una nuova su un valore `Run` vale `COSTLESS`, esce per prima e non è mai restituita. Non chiudere ciò che è in `dirty`, oppure applicare il numero massimo dopo `report()`.
2. **Alta. Voci protette senza limite.** `remove_clues` (`engine.rs:1525`) non azzera `slot.group` di voci di avvio e impostazioni quando se ne va il loro ultimo indizio: `is_open` le protegge finché vive la segnalazione. Molti valori che nominano lo stesso programma finiscono in una segnalazione sola, che tiene 100 indizi, ma tutte le voci restano: la memoria cresce senza limite. Provare con 20.000 valori lunghi verso lo stesso file.
3. **Alta. Le voci in attesa si spingono fuori tra loro.** Circa 1.100 valori `Run` da 7 KB con PowerShell nascosta fanno chiudere la segnalazione vera, poi altri 150 fanno dimenticare la sua voce, che vale quanto le finte ed è la più vecchia. Decisione: una voce in attesa conserva solo ciò che serve a riconoscerla e a unirla (chiave, destinazione, impronta del comando intero, un estratto corto), così i byte non decidono più e resta solo il limite di numero; tra quelle in attesa esce prima il livello più basso. Ciò che resta possibile, cioè migliaia di valori, va scritto con i numeri veri in `docs/rules.md` e nella descrizione: oggi c'è "not with values, however many".
4. **Media. `memory.rs:445`: "senza costo" guarda solo `chain`.** Un indizio con `suspects` o `members` li perde alla chiusura, e con loro il legame con chi ha scritto il valore e le azioni su di lui. Chiedere che siano vuoti anche quelli.
5. **Prove.** Le inondazioni di `floods.rs` per le voci di avvio usano solo valori firmati e senza indizi (`floods.rs:403`), e quelle di valori proteggono solo la segnalazione di un programma. Servono finte dello stesso tipo della vera: valori con PowerShell nascosta contro una segnalazione nata da un valore, prima, durante e dopo.

Anche dopo, in una richiesta a parte:

6. Le righe accorciate tengono solo i primi 256 caratteri: molti spazi nascondono la parte pericolosa a chi legge, e il testo corto sostituisce quello intero già salvato dal servizio. Tenere testa e coda.
7. I processi nella catena di una segnalazione non si tolgono e non sono contati nei suoi byte: contarli.
8. Collegamenti del browser ed estensioni non richiedono un programma e non sono "senza costo": 2.000 in dieci minuti chiudono segnalazioni vere. Dare un tetto per tipo, o far uscire prima chi arriva a raffica.
9. `shorten_findings` riconta solo la segnalazione corrente quando un processo è in più di una.

## H. Terza revisione della richiesta 43 (9c49d40) — fatto, la 43 è unita

I punti 1-5 della sezione G sono chiusi. Resta un difetto, nato dalla decisione scritta al punto G3, che era sbagliata per il caso normale. Da correggere prima di unire, sullo stesso ramo:

1. **Alta. Dopo un risveglio nessuna segnalazione può più togliere la voce di avvio.** La voce in attesa ha solo l'estratto del comando: `is_configured` (`engine.rs:2370`) è falso, la nuova segnalazione non propone `RemoveAutostart` e sostituisce la vecchia, che il servizio chiude (`findings.rs`, `is_closed`) insieme alla sua azione. Basta un comando sopra 256 byte, come una PowerShell codificata, e 24 ore di calma: nessuna inondazione. Correzione, tutte e due le parti:
   - la voce in attesa tiene **il comando intero** finché la tabella sta nei suoi byte; si accorcia solo quando li supera, dal livello più basso;
   - quando la voce è stata accorciata, la nuova segnalazione **non** sostituisce la vecchia: resta aperta, con il valore intero e la sua azione, e la nuova la nomina se il protocollo lo permette già.
   Prova nel servizio, non solo nelle regole: segnalazione su un comando lungo, 24 ore, il programma parte, poi l'azione si esegue davvero. Ripeterla dopo un'inondazione.
2. **Documenti.** La frase "The earlier finding … still has the whole value and its action" e quella simile in `docs/rules.md` devono diventare vere, o andare via. Scrivere anche che circa 10.000 voci finte di livello alto fanno uscire una voce vera in attesa di livello più basso, anche se scritta dopo.

## I. Dopo la 43, in una richiesta nuova

I punti G6-G9, e questi:

1. **Quarantena di un file dietro un collegamento tra cartelle.** Oggi è proposta e poi rifiutata: un malware può usarlo per restare. `FileFacts` porta il percorso reale quando è diverso da quello dell'evento; le regole applicano i controlli sul percorso (`may_be_in_windows`, separatori; `actions.rs:106-120`) a tutti e due; l'azione usa quello reale, e la segnalazione lo mostra, così la conferma lo comprende. Niente risoluzione silenziosa al momento della conferma: il collegamento può cambiare. Un percorso reale `\\?\Volume{...}` non ha quarantena.
2. **Un motivo suo per quel rifiuto**: una variante di `Failure` in `tripwarden-actions/src/run.rs:46` e `tripwarden-protocol/src/view.rs:50`, con il testo in `tripwarden-cli`.
3. **Molti programmi sullo stesso proxy.** Copie dello stesso programma che prendono la porta a turno fanno una segnalazione ciascuna, e oltre 1.500 da rivedere si mette da parte la più vecchia, cioè quella vera. Oltre un certo numero per indirizzo, mettere da parte le più nuove.
4. `tripwarden-cli/src/watch.rs:385`: `left_out` conta di nuovo ogni aggiornamento della stessa segnalazione.
5. L'uscita JSON di `not_the_service` non dice che cosa fare.
6. **Una cartella riempita apposta è essa stessa una segnalazione.** La cartella di avvio e quelle dei collegamenti ora si leggono a turni, ma chi le riempie più in fretta dei turni può ancora ritardare una voce vera, e oggi lo dice solo lo stato. Serve un evento come `HostsUnread` (`tripwarden-core/src/event.rs`), per esempio `FolderUnread { change, location, reason, suspects }`: aggiunto quando la cartella supera il massimo o un giro non finisce, tolto dopo un giro intero. La regola ne fa una segnalazione da rivedere che nomina la cartella e chi può averla riempita. Cambia il protocollo. Il primo agente lo invia da Windows.
7. **Una segnalazione vecchia già risolta non cambia stato.** Con due segnalazioni sulla stessa voce, l'utente la toglie dalla vecchia; al giro dopo la nuova può sostituirla, e `supersede` (`tripwarden-service/src/findings.rs:720`) trasforma "risolta" in "sostituita". Lasciare com'è ogni stato già chiuso. Prova nel servizio.
8. **Una segnalazione che resta aperta per sempre.** Se si chiude anche la più nuova su una voce prima che la voce sia tolta, `withdraw()` non raggiunge quella ancora più vecchia attraverso `closed[..].follows`.
9. **Costo di molte voci lunghe verso lo stesso file.** 5.000 valori da 7.000 caratteri costano circa 13 secondi di calcolo, 2,6 ms ciascuno (misurato su Windows; era così anche prima della 43): chiunque può scriverli e tenere occupato il motore. Trovare che cosa si ricalcola o si copia a ogni evento e farlo solo per ciò che cambia.

## J. Revisione della richiesta 48

La 48 si può unire: nessun difetto la blocca. Questi punti vanno su un ramo nuovo che parte da `findings-and-real-paths`. Il primo serve prima che il programma per Windows riempia `real_path`: comincia da lì. Per ogni punto, prima un test che fallisce.

1. **Un collegamento non deve far proporre la quarantena del file di un altro.** Un utente senza diritti crea una giunzione `C:\Users\io\j` verso la cartella di un altro utente o di un programma, e fa partire dal proprio avvio automatico `j\tool.exe`, non firmato. `autostart-unsigned` giudica il percorso scrivibile e propone la quarantena dell'**altro** file (`tripwarden-rules/src/actions.rs:114-133`). Quando `real_path` c'è, proporre la quarantena solo per indizi sul contenuto: programma malevolo noto o regola YARA. Togliere la voce di avvio resta proposto.
2. **Una catena nascosta può far perdere indizi e azioni** (sospetto, da confermare con il test). Ora le catene contano nei byte: con circa 64 programmi uno dentro l'altro e percorsi di oltre 16.000 caratteri, `cut()` in `engine.rs` tiene solo il primo indizio. Prima di qualunque indizio si devono lasciare i testi della catena, poi i suoi programmi.
3. **Poche segnalazioni enormi fanno chiudere quelle vere.** Il prezzo scritto in `docs/rules.md` (2.000 programmi, oppure 800-1.000 con i collegamenti) non vale per i byte: ne bastano circa cinque vicine a 4 MB, perché escono prima le più vecchie, non le più grandi (`engine/memory.rs`, `by_crowd`). Dare a ogni segnalazione una parte del limite, così escono prima quelle che la superano, e correggere il testo.
4. **Il file di prova EICAR non è una minaccia.** Tre rilevamenti di `EICAR_Test_File` nella storia di Defender danno `RecurringDetection` di livello alto. Un file di prova deve restare al livello informativo. Vale solo per i nomi con cui Defender chiama i file di prova, confrontati per intero: un nome che li contiene soltanto non basta.
5. **Una riga di comando accorciata deve dirlo.** Oltre 2.048 byte si vedono solo l'inizio e la fine: il testo e il JSON devono dire quanti caratteri mancano, anche senza pressione sulla memoria. Se è già così, basta un test.
6. **Il margine di memoria è finito:** 49,5 MB su 50 nella prova di `performance.rs`. Trovare che cosa si può ridurre in `FileFacts` e nei processi, senza alzare il limite.
7. **Una segnalazione che cambia spesso scrive troppo sul disco.** Misurato su Windows in due ore: 3.329 salvataggi e 37 riscritture del registro, circa 300 MB. La causa è una segnalazione informativa con 100 processi, salvata per intero (94 KB) a ogni programma che si avvia (`save` in `tripwarden-service/src/findings.rs`). Salvare subito ciò che conta: segnalazione nuova, livello, stato, azioni, un tipo di indizio mai visto. Il resto, cioè altri processi o orari dello stesso tipo, al massimo una volta al minuto per segnalazione e all'arresto. Anche chi riceve le novità non deve riceverne una per processo. Limite da provare: 3.000 avvii dello stesso programma in due ore scrivono meno di 15 MB. Dopo un arresto improvviso si può perdere solo l'ultimo minuto di quei dettagli, mai la segnalazione.

## K. Revisione della richiesta 49 (89a205d) — fatto e unito, resta il punto 5

I punti J1, J4, J5 e J6 sono a posto. Il primo punto qui sotto **blocca** l'unione: correggilo sullo stesso ramo. Gli altri, compreso J7, possono stare lì o in una richiesta dopo.

1. **Fatto in 9c56789, rivisto e unito.** Una segnalazione vera appena nata può uscire prima di quelle finte. In `in_order` (`engine/memory.rs`) la grandezza (`size`) viene prima della folla (`crowd`) e dell'età. Quando i byte sono troppi, una vera sopra gli 8 KB esce quindi prima di ogni finta più piccola, anche se è appena arrivata, e i collegamenti possono di nuovo spingere fuori un programma. Con la 48 non succedeva. Scenario: circa 2.000 finte da 7 KB che non si possono accorciare riempiono i 16 MB, poi arriva una famiglia vera da 20-200 KB, che viene segnalata e chiusa nello stesso evento. Rimedio proposto: far contare la grandezza solo per quelle davvero enormi (gradini a partire da circa un sessantaquattresimo del limite, 256 KB), oppure confrontare prima programmi e non programmi. Test: finte da 7 KB, poi una segnalazione di programma da 20 KB e una da 200 KB, che devono restare; e ancora il caso delle cinque da 4 MB. Se le finte da 7 KB non sono possibili, dillo con la prova. Correggere le due frasi di `docs/rules.md` che oggi non valgono: "se quella vera arriva dopo la massa, resta" e quella sui 20.000 collegamenti.
2. **Un programma lasciato dalla catena non porta più alla segnalazione, anche se è ancora vivo.** `give_up_chain` (`chains.rs`) lo toglie subito da `member_files`: un avvio automatico aggiunto dopo per il suo file non si unisce più. Con oltre 1.000 processi un malware può provocarlo. Tenere l'indice per file anche per quelli lasciati.
3. **`given_up` non è contato nei byte** e si pulisce solo quando la catena lascia altro. Contarlo o pulirlo in `remove_clues`.
4. **Un malware che diventa illeggibile dopo un nuovo avvio:** se i fatti nuovi non hanno impronta, sostituiscono quelli vecchi e la quarantena non è più proposta. Il test copre solo l'analisi illeggibile. Proporla con il contenuto ricordato, oppure scrivere che non succede.
5. **Una frase di `docs/rules.md` promette troppo.** "Poche enormi non chiudono quelle che c'erano già" vale solo per quelle più piccole della massa. Una vera grande, scritta prima, costa poco da far uscire: circa 3 finte uguali se è di 4 MB, circa 80 se è di 200 KB. Scriverlo.

## L. Revisione della richiesta 50 (86d47e5) — fatto e unito

Si può unire dopo la 49, che aspetta ancora il punto K1. Due correzioni piccole, da fare sullo stesso ramo della 50:

1. **Chi guarda una segnalazione deve vedere il processo vivo.** Per un programma che si riavvia, la versione salvata propone di terminare un processo già finito, mentre quello vivo aspetta fino a un minuto. Accettare la versione in attesa quando qualcuno chiede quella segnalazione (`Request::Finding`, prima di mostrarla). Con un test.
2. **Una riga di comando nuova può essere l'attacco.** Un secondo PowerShell dello stesso file e con lo stesso tipo di indizio passa per dettaglio (`said` in `pace.rs` non guarda le righe di comando): arriva fino a un minuto dopo, e si perde con un arresto improvviso. Se è già finito, la segnalazione può chiudersi come risolta prima che l'utente l'abbia letta. Accettare subito una riga mai vista su un processo nominato da un indizio, fino a un piccolo numero per segnalazione, così chi cambia riga ogni volta non fa tornare le troppe scritture. Con i due test, e quello di `writes.rs` con una riga diversa a ogni avvio.

## M. Piccoli punti rimasti dopo la 49 e la 50

Nessuno è urgente: una sola richiesta, insieme a K5.

1. **`--revision` con un programma che si riavvia di continuo.** `act`, `dismiss` e `ignore --revision N` dopo `show` rispondono `Changed` ogni volta che una versione aspetta, perché è la lettura stessa ad accettarla (`tripwarden-cli/src/run.rs:737`, `tripwarden/src/commands.rs:222`). Chi usa gli script non riesce mai ad agire. Accettare il numero indicato se le azioni e gli indizi sono gli stessi di allora; se è cambiato qualcosa da leggere, `Changed` resta giusto.
2. **I fatti ricordati di un file ora illeggibile vanno dichiarati.** La quarantena proposta con ciò che si è letto l'ultima volta (`tripwarden-rules/src/actions.rs:153`) mostra firma e percorso come se fossero di adesso. Dire nel testo e nel JSON che il file ora non si può leggere e che i dati sono dell'ultima lettura.
3. **Un file illeggibile e poi cancellato, con il programma ancora attivo** (sospetto): l'unione dei fatti in `engine.rs:210-229` tiene il vecchio `unexamined`, e la quarantena resta proposta per un file che non c'è più. Prima il test.
4. **`docs/command-line.md`** dice il limite di 16 righe nuove per segnalazione, ma non che si può consumare apposta con righe innocue: allora quella vera aspetta fino a un minuto. Scriverlo.

**K5 e M: fatti e uniti con la richiesta 51.**

## Consegna

Come i giri precedenti: contesto, prove eseguite sul Mac, che cosa verificare su Windows, che cosa resta aperto.
