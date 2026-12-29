# Definizioni delle regole

Completa la sezione 7 del [progetto](superpowers/specs/2026-12-27-tripwarden-design.md). Gli elenchi sono il punto di partenza: si tarano durante le due settimane di osservazione. Stanno in tabelle, separate dal motore.

I confronti ignorano maiuscole e minuscole. `Windows`, `Program Files`, `Users` e `ProgramData` indicano le cartelle reali del PC, ricevute da chi crea il motore; i valori predefiniti sono su `C:`.

## Termini

| Termine | Definizione |
|---|---|
| Non firmato | `Signature::Unsigned` o `Signature::Invalid`. `None` è sconosciuto e non basta |
| Cartella insolita | Dentro `AppData\Local\Temp`, `Windows\Temp`, `Downloads`, `Users\Public`, `$Recycle.Bin`, oppure `hidden == Some(true)`. Il nome che inizia con un punto e la provenienza da Internet, da soli, non contano |
| Scrivibile dall'utente | Tutto ciò che è fuori da `Windows`, `Program Files` e `Program Files (x86)`, più `Windows\Temp` |
| Interprete | `cmd`, `powershell`, `pwsh`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32` |
| Programma per documenti | `winword`, `excel`, `powerpnt`, `outlook`, `onenote`, `msaccess`, `mspub`, `visio`, `soffice.bin`, `acrord32`, `acrobat`, `foxitpdfreader`, `foxitreader`, `sumatrapdf` |
| Strumento abusato | `AddInProcess`, `AddInProcess32`, `AddInUtil`, `RegAsm`, `RegSvcs`, `InstallUtil`, `aspnet_compiler`, `jsc`. Esclusi `MSBuild`, `csc`, `vbc` e `cvtres`, comuni nelle compilazioni |
| Nome di Windows | `svchost`, `lsass`, `csrss`, `smss`, `wininit`, `winlogon`, `services`, `explorer`, `spoolsv`, `taskhostw`, `dwm`, `conhost`, `RuntimeBroker`, `sihost`, `ctfmon`, `dllhost`, `userinit`, `fontdrvhost`, e gli interpreti `cmd`, `powershell`, `rundll32`, `regsvr32`, `mshta`, `wscript`, `cscript` |
| Comando nascosto | `-WindowStyle Hidden` o `-EncodedCommand`, anche abbreviati come accetta PowerShell (`-w hidden`, `-enc`, `-e`), con `-` o `/` |
| Scarica ed esegue | Nello stesso testo, uno tra `DownloadString`, `DownloadFile`, `DownloadData`, `Invoke-WebRequest`, `iwr`, `Invoke-RestMethod`, `irm`, `Start-BitsTransfer`, `Net.WebClient` **e** uno tra `Invoke-Expression`, `iex`, `Start-Process`, `[scriptblock]::Create`, `Assembly]::Load`. Nomi brevi solo come parole intere; `` ` `` e `^` si ignorano |

## Quando scatta ogni regola

| Regola | Condizione |
|---|---|
| `defender-weakened` | Defender spento con `replaced_by_other == Some(false)`, oppure esclusione ampia aggiunta o presente |
| `defender-narrow-exclusion` | Ogni altra esclusione aggiunta o presente |
| `known-malware` | `FileAnalysis.known` presente. Il motore **non** interroga gli elenchi: lo fa il servizio, che poi invia `FileAnalysis`. Un `DefenderDetection` non basta: Defender l'ha già bloccato |
| `system-name-imitation` | Nome di Windows fuori da `Windows`, quando arrivano i fatti sul file e la firma non è `Microsoft`, anche se è sconosciuta: qui l'indizio è la posizione |
| `document-spawns-interpreter` | Il padre **diretto** di un interprete è un programma per documenti |
| `autostart-hidden-interpreter` | Avvio automatico che lancia un interprete con comando nascosto, scarica ed esegue, o un indirizzo `http` passato a `mshta`, `wscript` o `cscript` |
| `abused-windows-tool` | Il padre diretto di uno strumento abusato non è firmato |
| `autostart-unsigned` | Il file di un avvio automatico non è firmato e sta in una cartella scrivibile dall'utente |
| `suspicious-powershell` | `powershell` o `pwsh` con comando nascosto, oppure scarica ed esegue nella riga di comando o in `ScriptBlock`. Mai per il testo di un avvio automatico, che ha la sua regola. **Debole** se c'è solo `-EncodedCommand`, senza finestra nascosta, e il padre ha firma `Trusted`; con firma `Microsoft` o sconosciuta resta media |
| `yara-match` | Una corrispondenza in `FileAnalysis`, con il peso indicato lì |
| `unsigned-unusual-folder` | Si avvia un programma non firmato da una cartella insolita |
| `recurring-detection` | Terzo `DefenderDetection` con la stessa `threat` in 30 giorni. **Debole** per il file di prova EICAR, che non fa danni: solo i nomi `EICAR_Test_File` e `Virus:DOS/EICAR_Test_File`, confrontati per intero senza distinguere le maiuscole |
| `outside-extension` | Estensione di Chrome, Edge o Firefox installata da un criterio di gruppo su un PC che nessuna organizzazione gestisce: **media**. Installata da registro o file con un indirizzo di aggiornamento che non è il negozio di quel browser (Edge accetta anche quello di Chrome): **debole**. Se non si sa se il PC è gestito, il criterio non conta |
| `unsigned-proxy` | Il proxy di Windows, o il suo script di configurazione, è servito da un programma su questo PC non firmato o non esaminato. Che il proxy sia locale lo dice chi raccoglie gli eventi. Un proxy altrove, o di un programma firmato, da solo non è nulla. L'indizio si unisce, senza limite di tempo, agli altri sullo stesso file |
| `hosts-redirect` | Riga del file `hosts` che riguarda un sito di sicurezza, di aggiornamento o di una banca (il nome o un nome sotto di esso, a etichette intere). Le righe che bloccano (indirizzo di questo PC o nullo) contano solo per sicurezza e aggiornamenti: gli elenchi che bloccano la pubblicità sono comuni. Un indizio solo per ogni sito dell'elenco e per tipo (bloccato o deviato), anche con migliaia di righe, e una sola segnalazione per tipo, qualunque sia il numero dei siti. Gli elenchi stanno in `tables.rs` e non sono completi |
| `browser-shortcut` | Collegamento di un browser (`chrome`, `msedge`, `firefox`, `brave`, `opera`, `vivaldi`, `chromium`, `iexplore` e i loro `_proxy`) con un'opzione pericolosa (estensione caricata da una cartella, difese spente, proxy o nomi deviati, comando a distanza, programmi eseguiti dentro il browser; l'elenco è in `tables.rs`): **media**. Con un indirizzo aggiunto: **debole**. Profilo e modalità applicazione mai. Gli argomenti si dividono come fa Windows (`CommandLineToArgvW`) e si tolgono gli spazi ai lati di ciascuno; `marionette` conta solo per Firefox. Si giudica tutta la riga, anche se molto lunga |
| `unread-hosts` | Il file `hosts` c'è ma non è stato letto (evento `hosts_unread`; `removed` quando si torna a leggerlo). Troppo grande: **media**, perché nessun elenco vero si avvicina al limite, che chi raccoglie gli eventi tiene ad almeno 64 MiB. Trattenuto o illeggibile: **debole**, e **media** dalla quinta lettura mancata. Chi raccoglie gli eventi ripete `added` a ogni lettura mancata, almeno un minuto dopo la precedente; una ripetizione più vicina non conta. Sono quindi almeno quattro minuti: un antivirus o un editor che tiene il file per un momento non ci arriva, e un salto dell'orologio aggiunge una lettura, non il tempo che copre. `removed` da solo non azzera il conto: serve che il file si legga per cinque minuti di seguito, circa quanto serve per arrivare a **media**, altrimenti chi lo lascia libero un momento ogni tanto lo terrebbe per ore senza farsi notare. Ciò che si sapeva dalle righe resta. Nel livello conta come la stessa regola di `hosts-redirect` |
| `unread-folder` | Una cartella che dice che cosa parte (quella di avvio, quelle con i collegamenti dei browser) non viene letta fino in fondo (evento `folder_unread`; `removed` dopo una lettura intera): contiene più voci di quante se ne leggono in una volta, un programma la tiene, oppure un giro non finisce. **Media** in ogni caso: chi la riempie o la tiene apposta ritarda la scoperta di una voce vera. La segnalazione nomina la cartella e, come sospetti, i programmi che possono averla riempita. Una per ogni cartella sorvegliata, mai per una che sta al suo interno |
| `findings-flood` | La alza il servizio, non il motore: troppe segnalazioni tolgono il posto ad altre. Scatta quando se ne mette da parte una cambiata da meno di 7 giorni, quando se ne mettono da parte 100 in un giorno, o quando una nuova non trova posto. È una sola, sempre `High`, con numero 0 e un posto riservato; si aggiorna al massimo una volta al minuto e cita i programmi che ricorrono di più |
| `unexamined-program` | Un file che c'è ma non si è potuto esaminare (troppo grande, trattenuto, illeggibile: firma sconosciuta): si avvia da una cartella scrivibile dall'utente, oppure lo esegue un avvio automatico. **Debole** |

**Utente.** Proxy, estensioni e collegamenti sono per utente: il tipo dice se valgono per tutto il PC (anche il desktop pubblico) o per un utente, con il suo identificativo, che fa parte di ogni confronto e di ciò che si ignora. L'identificativo è un dato personale: le spiegazioni e la richiesta a un'IA non lo riportano.

**Un solo proxy.** Per ogni utente e tipo (server, script) Windows ne ha uno: un valore nuovo, `added` o `present`, prende il posto degli altri dello stesso utente e tipo, che contano come rimossi. Se uno di essi torna, è una novità.

**Un indizio per ogni programma che serve il proxy.** Se un programma lascia l'indirizzo a un altro, ciò che si è detto del primo resta, con le sue azioni, e il secondo ha una segnalazione sua. Anche molti programmi che si danno il cambio non tolgono nulla l'uno all'altro: quante segnalazioni restano aperte lo decide il limite di tutte. Raggiunto quel limite (1.500 da rivedere), se più di 20 parlano solo dei proxy di uno stesso utente si mette da parte la più recente di queste, mai quella del proxy in uso; altrimenti quella ferma da più tempo. Conta l'utente e non l'indirizzo, perché cambiare porta non costa nulla. Chi facesse girare molti programmi finti prima di quello vero farebbe mettere da parte quest'ultimo, una volta lasciata la porta: resta elencato, con le sue azioni, e la segnalazione `findings-flood` lo dice.

**Tornare innocuo.** Un'estensione, un proxy o un collegamento che arriva `added` con un contenuto che le regole non guardano più (negozio del browser, nessun programma locale o programma firmato, nessuna opzione né indirizzo) conta come rimosso. Un criterio su un PC che non si sa se è gestito non conta come tale.

**Programmi non esaminati.** Sono comuni i giochi e i programmi di installazione grandi e legittimi: l'indizio da solo, o ripetuto, resta `Info`. Nel livello conta come la stessa regola di `unsigned-unusual-folder` (un grande installatore estrae spesso aiutanti non firmati: insieme restano `Info`); con un indizio di un'altra regola si somma, e un programma non esaminato vale come non firmato per `abused-windows-tool` (se sta in una cartella scrivibile o ha un avvio automatico) e per unire gli indizi sullo stesso file. Un file che non c'è più non ha un motivo e non fa scattare nulla. Se la firma viene letta dopo, ciò che si era presunto non conta più: se resta solo quello, la segnalazione rimane, `Info` e senza azioni. Una firma `Microsoft` o `Trusted` letta dopo non vale per ciò che era partito se il file era troppo grande (è un altro file) o se arriva oltre 2 minuti dopo l'avvio.

Per `document-spawns-interpreter` e `abused-windows-tool` il soggetto dell'indizio è il figlio. Anche il padre diretto è citato: sta in `programs` con `suspected: false`.

**Esclusione ampia:**
- *Percorso:* la radice di un disco; `Users`, `Windows`, `System32`, `ProgramData`, `Program Files`; la cartella di un utente e, al suo interno, `AppData`, `Local`, `Roaming`, `Temp`, `Downloads`, `Desktop`, `Documents`; oppure un percorso con un carattere jolly in una delle prime tre cartelle. Un `\*` finale si ignora. È ampio anche un nome di file con carattere jolly e un'estensione dell'elenco qui sotto, o `*`, se la cartella è ampia, manca o è una delle prime due (`*.exe`, `C:\*.exe`, `C:\Users\*.exe`). Le sottocartelle di queste sono limitate.
- *Estensione:* `exe`, `dll`, `sys`, `scr`, `com`, `bat`, `cmd`, `ps1`, `vbs`, `vbe`, `js`, `jse`, `wsf`, `hta`, `msi`, `lnk`, `jar`, con o senza punto.
- *Processo:* un interprete, uno strumento abusato o un nome di Windows.

**Comandi degli avvii automatici:** l'interprete si cerca anche dopo un programma che ne avvia un altro: `cmd /c` o `/k`, anche attaccato al comando, `start`, `conhost`, `forfiles`, `pcalua`.

**Percorsi:** chi raccoglie gli eventi consegna percorsi completi, senza `..`, barre doppie, nomi corti, punti o spazi finali. Se il motore ne riceve uno che contiene `..`, non lo considera mai dentro `Windows` o `Program Files`.

## Come si formano i gruppi

1. Un indizio su un processo appartiene al gruppo del suo **capostipite**: si risale di padre in padre finché il padre è sconosciuto o è un separatore.
2. **Separatori:** `explorer`, `services`, `svchost`, `taskhostw`, `wininit`, `winlogon`, `userinit`, `sihost`, `RuntimeBroker`, `WmiPrvSE`, `WindowsTerminal`, `OpenConsole`, `conhost`, `Code`, `devenv`, `idea64`, `phpstorm64`, `webstorm64`, `pycharm64`, `rustrover64`, `claude`, `codex`, `ChatGPT`, `agy`. Valgono solo con firma `Microsoft` o `Trusted`, o se stanno in `Windows`: un falso `explorer.exe` non separa nulla. Chi crea il motore può aggiungerne altri, per percorso completo.
3. Una shell (`cmd`, `powershell`, `pwsh`, `bash`) è un separatore solo se il suo padre è un separatore o è sconosciuto: è il terminale dell'utente. Se l'ha avviata un altro programma, o se ha un indizio proprio, fa parte della catena: un PowerShell nascosto resta unito a ciò che lancia.
4. Un indizio entra nel gruppo se dista al massimo 10 minuti dall'ultimo indizio del gruppo. Altrimenti ne inizia uno nuovo.
5. **File:** un avvio automatico, o un proxy servito da questo PC, si unisce, senza limite di tempo, al gruppo dei processi con lo stesso percorso. Non uniscono mai i file firmati Microsoft o in `Windows`, altrimenti tutto ciò che usa PowerShell finirebbe insieme. Il legame nasce solo quando la firma è nota.
6. **Sospetti:** un solo processo in `suspects` unisce l'indizio al suo gruppo. Con più sospetti, o se l'unico è un separatore, l'indizio resta da solo. In entrambi i casi compaiono in `programs` con `suspected: true`, salvo che siano citati anche da un altro indizio.
7. Se un legame unisce due gruppi già segnalati, resta l'`id` più basso e l'altro va in `supersedes`.

`Change::Present` fa scattare le regole, ma l'indizio si unisce ad altri solo tramite il file.

## Memoria

- Processi terminati e indizi: dimenticati dopo 10 minuti, se il gruppo non ha prodotto segnalazioni.
- Impostazioni del proxy in attesa dei fatti sul programma: una per utente e tipo, 64 in tutto; quando sono troppe perde la sua più vecchia l'utente che ne ha di più, mai uno che ne ha di meno. Testi letti dalle altre posizioni: identificativo di un'estensione 128 caratteri; identificativo di un utente 200; indirizzi, valori e opzioni 2.048; indirizzo di una riga di `hosts` 64. Ciò che conta si giudica prima di accorciare. Ciò che si accorcia porta in coda l'impronta SHA-256 del testo intero, così due testi che differiscono solo oltre il taglio restano diversi, anche per gli elementi ignorati.
- Fatti sui file: gli ultimi 20.000 percorsi. Il servizio li reinvia almeno ogni ora per i programmi che si avviano, e sempre per i file degli avvii automatici.
- Avvii automatici: 10.000. Rilevamenti di Defender: 30 giorni; all'avvio il servizio reinvia lo storico.
- Segnalazioni: aggiornabili per 24 ore dall'ultimo indizio. Se più tardi un indizio si collega allo stesso avvio automatico, nasce una segnalazione nuova con entrambi gli indizi. La vecchia va in `supersedes` solo quando la nuova offre tutto ciò che dalla vecchia si può ancora fare: chi conserva le segnalazioni chiude quella sostituita, con le sue azioni. Fino ad allora restano aperte tutte e due. Non conta più ciò che non si può più fare: un processo finito, un file con un altro contenuto, un'impostazione tolta. Di quelle chiuse si ricorda che cosa offrivano, per 4 MB in tutto: una che ne resta fuori, o che offriva più di 100 azioni o un file con un percorso oltre 1.000 byte, non è mai sostituita e tiene le sue azioni.

**Limiti in byte**, perché quelli sul numero non limitano i testi. Si contano quando un record entra, cambia o esce; superato il limite si libera un ottavo. Chi riempie una tabella decide quanti record arrivano, quando e quanto lunghi: non deve poter decidere che cosa esce. Lo stesso ordine vale quindi per i limiti sul numero e per quelli in byte, e la lunghezza da sola conta solo a parità del resto. Ciò che non può uscire toglie posto agli altri, a cui resta comunque un quarto del limite; per gli avvii automatici no: tutto il limite è per quelli senza una segnalazione aperta, perché gli altri stanno già nel limite delle segnalazioni.

- Segnalazioni aperte: 2.000 e 16 MB, contate come si scrivono. Chiudersi vuol dire non ricevere più aggiornamenti: una segnalazione è sempre restituita prima di chiudersi. Si chiudono prima quelle i cui indizi tornano tutti ai loro avvii automatici, se ci sono ancora e non sono cambiati, da dove si uniscono a ciò che arriva dopo, e che non sanno chi può averli scritti; poi, se non basta, si accorciano a 256 byte, inizio e fine con gli spazi ripetuti contati una volta, le righe di comando che le altre mostrano; poi si chiudono quelle senza indizi da più di 10 minuti, dal livello più basso e dalla più vecchia; solo alla fine le recenti. Tra le recenti esce prima il tipo che affolla la tabella: prima si confrontano quelle nate da un programma e quelle per cui basta scrivere (collegamenti del browser, estensioni, valori con più scrittori possibili), poi i tipi di queste ultime tra loro. In un tipo esce prima la più vecchia. Misurato: 20.000 collegamenti o valori non chiudono la segnalazione recente di un programma; la chiudono 2.000 programmi, ciascuno con la sua segnalazione, o tra 800 e 1.000 insieme ad altrettanti collegamenti o più. Una segnalazione dello stesso tipo della massa si chiude dopo 2.000. Quando sono troppi i byte, nel tipo che affolla esce prima non la più vecchia, ma quella dopo cui è arrivato di più, contando ogni segnalazione arrivata dopo per non più della grandezza di quella che si giudica. Così una appena arrivata non esce per prima, per quanto sia grande, e quelle enormi non chiudono quelle più piccole che c'erano già: per farlo bisogna riempire la tabella di segnalazioni non più grandi. Una segnalazione vera grande, scritta prima, costa quindi poco: la chiudono 4 finte uguali se è di 4 MB, circa 80 se è di 200 KB. Il prezzo più basso misurato, in programmi da avviare entro 10 minuti, con segnalazioni finte in cui nulla si può accorciare, non più grandi di quella vera: 1.961 per una segnalazione vera di 3 KB, 811 per una di 20 KB, 274 per una di 200 KB, 210 per una di 4 MB. Nei byte di una segnalazione contano anche i processi sopra quelli dei suoi indizi, che ricorda senza mostrarli: se da sola supera 4 MB si accorciano prima le loro righe di comando, poi si lasciano quei processi, dal più lontano dagli indizi, e solo alla fine si scartano indizi. Di un processo lasciato restano la chiave e un'impronta del percorso, che contano nei byte: ciò che la famiglia fa dopo si unisce ancora, e così un avvio automatico aggiunto dopo per il suo file, anche quando il processo è stato dimenticato.
- Righe di comando dei processi: oltre 2.048 byte restano l'inizio e la fine, con gli spazi ripetuti contati una volta. Quanti caratteri mancano, dopo uno o due tagli, lo dice un numero a parte (`command_omitted`) e non il testo, che scrive chi avvia il programma.
- Processi: 20.000 e 16 MB. Quelli citati da una segnalazione aperta restano sempre. Prima si accorciano a 256 byte, allo stesso modo, le righe di comando dei processi non citati (le regole hanno già giudicato la riga intera all'avvio); poi si dimenticano i terminati, prima quelli con un percorso oltre 4.096 caratteri; poi i terminati da cui discende un processo vivo; poi quelli terminati da meno di 2 minuti di cui mancano ancora i fatti sul file; e solo alla fine i vivi, i cui eventi e figli successivi non si collegano più a ciò che hanno fatto.
- Avvii automatici: 10.000 e 16 MB, senza contare quelli con un indizio in una segnalazione aperta, che restano. Escono prima i rimossi, poi quelli con testi oltre 4.096 caratteri, poi i più vecchi, poi quelli con indizi in attesa, dal livello più basso e dal più vecchio. Chi aspetta i fatti sul suo file esce per ultimo, per 2 minuti al massimo, e solo i più recenti fino a metà della tabella. Un avvio automatico dimenticato, rivisto, conta come nuovo.
  - Quando la segnalazione si chiude, l'avvio automatico tiene il comando intero finché la tabella sta nei suoi 16 MB. Quando li supera escono prima i rimossi e quelli lunghi senza indizi; se non basta, i comandi oltre 256 byte di quelli in attesa si riducono, dal livello più basso e dal più vecchio, a un estratto (inizio e fine, con gli spazi ripetuti contati una volta) più l'impronta SHA-256 del comando intero, che lo riconosce se è elencato di nuovo. Solo dopo escono anche quelli in attesa.
  - Una segnalazione che nasce da un estratto lo mostra ma non propone di togliere l'avvio automatico, perché l'azione confronta il valore. Per questo non sostituisce la precedente, che resta aperta con il valore intero e la sua azione. Quando l'avvio automatico è elencato di nuovo, il comando torna intero, la nuova propone l'azione e sostituisce la precedente.
  - Quanto resiste un avvio automatico vero di cui non si sa chi l'ha scritto, misurato con valori finti che avviano una PowerShell nascosta, scritti dopo di lui e prima che il suo programma parta: 11.999 con comandi di 10 caratteri, 11.875 di 3.900, 11.532 di 7.000, 10.272 di 30.000. Oltre, ciò che fa il suo programma apre una segnalazione a parte; quella sul valore è già stata restituita e resta. Tra quelli in attesa esce prima il livello più basso: 10.000 valori finti di livello alto fanno uscire un avvio automatico vero di livello più basso anche se è scritto dopo di loro, una volta chiuse le segnalazioni. Se il valore vero ha nome, posizione e destinazione (contata due volte) oltre 700 byte in tutto, esce prima degli altri in attesa: ne bastano 1.500 con nomi di 16.000 caratteri.
- Fatti sui file: 20.000 e 16 MB. Restano i file di un avvio automatico, di un proxy, di un processo citato da una segnalazione aperta o oggetto di un indizio. Quelli usati negli ultimi 2 minuti escono per ultimi, fino a metà dello spazio che gli altri lasciano; degli altri, per ultimi quelli con un risultato positivo dell'analisi.
- Esclusioni e altre impostazioni: 10.000 e 8 MB. Quelle con un indizio in una segnalazione aperta restano; escono prima le rimosse, poi le più vecchie. Un'impostazione dimenticata, rivista, conta come nuova.
- Nome di una minaccia di Defender: 200 caratteri.

**Spazio restituito:** al massimo una volta al minuto, le tabelle con più di 1.024 posti usate per meno di un quarto si restringono al doppio di ciò che contengono.

**Limiti di un gruppo:** 100 indizi e 1.000 processi. Oltre i 1.000 processi si lasciano prima quelli sopra i processi degli indizi, dal più lontano, senza perdere indizi. Un avvio automatico o un'impostazione di cui si scarta l'ultimo indizio non è più trattenuto dalla segnalazione, ma vi porta ancora ciò che arriva dopo finché è ricordato. Oltre il limite si scarta prima ciò che si ripete, cioè stessa regola e stesso file, e poi il più vecchio tra gli indizi più deboli. Un file mai visto nel gruppo entra sempre, così molte copie innocue non nascondono quella vera.

## Azioni proposte

Solo per `Review` e `High`.

| Indizio | Azioni |
|---|---|
| Defender spento | `EnableDefender` |
| Esclusione ampia; esclusione limitata solo in un gruppo `High` | `RemoveExclusion` |
| Avvio automatico | `RemoveAutostart` e, se il file non è firmato, `Quarantine` |
| Programma non firmato citato da un indizio | `Quarantine` e, se ancora attivo, `TerminateProcess` |
| `known-malware` | Come sopra, anche se la firma è `Trusted` |
| Interprete o strumento abusato nel gruppo, ancora attivo | `TerminateProcess` |
| `recurring-detection`, `findings-flood`, `unread-hosts`, `unread-folder` | Nessuna |
| Estensione di un browser, proxy, riga di `hosts`, collegamento | Nessuna: non si sa ancora annullare. Se l'azione chiude o mette in quarantena il programma che serve un proxy, o ne toglie l'avvio automatico (dal prossimo avvio di Windows), il suo testo avverte che il browser non andrà più in rete finché il proxy non si toglie a mano. Quali programmi servono un proxy lo dice il motore nella segnalazione (`proxy_programs`), anche quando il proxy non ha dato indizi; la segnalazione si aggiorna se il proxy cambia dopo |

Mai proposte:
- `Quarantine` con firma `Microsoft` o sconosciuta, impronta sconosciuta, percorso in `Windows` o `lossy`;
- azioni su un programma con `suspected: true` o su un separatore;
- `TerminateProcess` per `System`, `smss`, `csrss`, `wininit`, `services`, `lsass`, `winlogon` e `svchost` in `Windows`.

**File dietro un collegamento tra cartelle.** I fatti di un file portano il percorso reale (`real_path`) quando è diverso da quello dell'evento. La quarantena usa quello reale e la segnalazione mostra tutti e due, prima della conferma; niente si risolve dopo. I divieti qui sopra valgono per entrambi i percorsi: basta che uno sia in `Windows`, di un separatore o `lossy`. Se il percorso reale non comincia con la lettera di un disco (un volume senza lettera, un altro PC) la quarantena non si propone. Dietro un collegamento si propone solo per ciò che il file contiene, cioè `known-malware` o `yara-match`, trovati nello stesso contenuto che si sposterebbe: chiunque può collegare una sua cartella a quella di un altro utente, e la posizione del collegamento o la firma mancante farebbero togliere un file che chi ha creato il collegamento non può toccare. Togliere l'avvio automatico e terminare il processo restano proposti.

**File che non si legge più.** Se l'ultimo contenuto letto era quello di un `known-malware` o di uno `yara-match` della segnalazione, e poi il file c'è ancora ma non si può leggere, la quarantena resta proposta con quel contenuto e con il percorso e la firma letti allora: nascondersi non salva. L'azione confronta comunque il contenuto. La segnalazione mostra quei dati e, accanto, perché ora il file non si legge (`unexamined` insieme a impronta e firma): lo dicono anche i testi, pure accanto alla quarantena. Non vale se il file è sparito, se intanto si è letto un altro contenuto o se la firma era di Microsoft o sconosciuta. Quando il file sparisce la quarantena si ritira, anche se il programma era partito mentre il file non si leggeva; chiudere il programma resta proposto e la segnalazione non cambia livello. Finché gira un programma partito da quel file, però, una sola lettura che non lo trova non basta: chi lo ha avviato può spostarlo per un attimo. La quarantena resta, con i dati di prima segnati come tali (`unexamined`: `unreadable`), e si ritira solo se una lettura almeno 5 minuti dopo la prima non lo trova ancora, o subito quando finisce l'ultimo di quei programmi. Se il file si rivede con quel contenuto, i dati tornano attuali o la quarantena torna, subito. La seconda lettura la fa il servizio: un file che manca si ricerca dopo 5, 30 e 90 secondi e dopo 10 minuti, per non più di 32 file insieme. Quelli oltre non si ricercano, e la quarantena resta: è innocuo, perché l'azione non trova il file e lo dice. Dietro un collegamento tra cartelle resta proposta finché ci si ricorda del programma: chi ha fatto il collegamento può toglierlo, e il file resta dov'è.

## Elementi ignorati

| Regola | Che cosa si può ignorare |
|---|---|
| `unsigned-unusual-folder`, `yara-match`, `system-name-imitation`, `known-malware` | Il file del programma |
| `unexamined-program` | La cartella del programma (il file non ha impronta); per un avvio automatico, quell'avvio con lo stesso comando |
| `abused-windows-tool`, `suspicious-powershell` | Il file del programma che li ha avviati; se è sconosciuto, niente |
| `document-spawns-interpreter` | Il file del programma per documenti |
| `autostart-unsigned`, `autostart-hidden-interpreter` | Quell'avvio automatico, con lo stesso comando |
| `defender-narrow-exclusion`, `defender-weakened` per un'esclusione | Quell'esclusione |
| `defender-weakened` per Defender spento, `recurring-detection`, `findings-flood`, `unread-hosts`, `unread-folder` | Niente |
| `outside-extension` | Quell'estensione di quell'utente, dalla stessa origine e con lo stesso indirizzo |
| `unsigned-proxy` | Quell'impostazione del proxy di quell'utente, servita dallo stesso programma |
| `hosts-redirect` | Quella riga: lo stesso nome allo stesso indirizzo. La segnalazione si chiude quando sono ignorate tutte le sue |
| `browser-shortcut` | Quel collegamento di quell'utente, con lo stesso programma e le stesse opzioni |

Una cartella ignorata vale solo per gli indizi deboli e medi.
