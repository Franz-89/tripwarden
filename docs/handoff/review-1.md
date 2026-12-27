# Prima revisione delle parti A, B, C, D

Per il secondo agente. Le nove PR sono state unite in una copia con il codice Windows: compilano insieme e i 368 test passano su Windows. Due revisori hanno poi letto il codice; qui restano solo i punti da correggere.

**Come procedere:** per ogni punto scrivi prima un test che fallisce. Se il test dimostra che il punto è sbagliato, non correggerlo e scrivilo nella PR. Correggi nel ramo indicato, senza creare PR nuove, e aggiorna la descrizione. Le PR 6 e 7 vengono unite per prime: poi porta `initial-development` negli altri rami.

## A. Regole: ramo `rules-actions` (PR 5)

`docs/rules.md` è stato precisato: rileggi "Esclusione ampia", "Comandi degli avvii automatici", "Limiti di un gruppo" e "Percorsi".

**Gravi**
- [ ] `engine.rs`, limite di 100 indizi per gruppo: dopo 100 copie innocue, il programma vero non compare più tra indizi, programmi e azioni. Lo stesso per la 101ª esclusione.
- [ ] `engine.rs`, processi di un gruppo: crescono senza limite anche quando il loro indizio viene scartato.
- [ ] `engine.rs`, `FileFacts` per un file avviato migliaia di volte: ogni istanza ricalcola tutto il gruppo. Con 10.000 istanze il tempo esplode. Ricalcolare ogni gruppo una volta sola e trovare i processi per gruppo senza scorrerli tutti. Aggiungere questo caso al test di velocità: meno di 1 s.
- [ ] `definitions.rs`, `is_broad_path`: `*.exe`, `C:\*.exe` e `C:\Users\*.exe` risultano limitate.
- [ ] `engine.rs`, `defender_state`: dopo `(false, Some(false))` arriva `(false, Some(true))`, cioè un altro antivirus si è registrato. La segnalazione resta aperta e propone ancora `EnableDefender`.
- [ ] `definitions.rs`, avvii automatici: `conhost.exe --headless powershell -w hidden …` non è riconosciuto. Lo stesso con `forfiles` e `pcalua`.

**Medi**
- [ ] `cmd /cpowershell …` e `cmd /s /cpowershell …`, con l'opzione attaccata al comando.
- [ ] Nomi con punti o spazi finali: `powershell.exe.` avvia comunque PowerShell.
- [ ] Doppio trattino in `pwsh`: `--enc`, `--w hidden`.
- [ ] Un elemento ignorato tramite il programma padre non vale se i fatti sul padre arrivano dopo. Ricontrollare quando arrivano; se restano solo indizi ignorati, la segnalazione si aggiorna senza azioni.
- [ ] `now` cresce soltanto: un evento con data futura ferma le pulizie a tempo. Ignorare per l'orologio interno un evento oltre 5 minuti avanti rispetto al precedente, finché un secondo evento non lo conferma.

## B. Elenchi: ramo `intel-update` (PR 3)

- [ ] `update.rs`: un indice troppo piccolo riceve il nome definitivo **prima** del controllo sulla dimensione. Se il processo si ferma lì, diventa quello in uso. Controllare prima di pubblicare.
- [ ] `list.rs`: controllare il numero di voci dello ZIP prima di caricarne l'elenco, contando anche i nomi ripetuti.
- [ ] `list.rs`: con tutte le impronte nella stessa partizione la memoria cresce fino a circa 128 MB. Imporre un limite o suddividere ancora.
- [ ] `update.rs`: leggere al massimo 64 byte dal file con la data del prossimo aggiornamento.
- [ ] `index.rs`: rifiutare un indice con zero impronte o con più di quante `build_index` ne possa creare, prima di leggerlo tutto.

## C. Analisi: PR nuova, piccola, dopo l'unione delle PR 6 e 7

- [ ] `protocol.rs`: la stessa riga di richiesta al limite di 1 MiB è accettata con `\n` e rifiutata con `\r\n`.
- [ ] `protocol.rs`: imporre 64 MB come massimo anche se chi chiama passa limiti più alti.
- [ ] `YaraMatch` non ha un posto per l'autore della regola, richiesto da molte licenze. Il campo `author: Option<String>` ora c'è in `tripwarden-core`: compilarlo dai metadati `author`, al massimo 200 caratteri. Nella parte D mostrarlo accanto alla regola, dopo la pulizia.

La soglia di `score` resta 75 per l'osservazione.

## D. Spiegazioni: ramo `explain-request` (PR 10)

**Dati personali**
- [ ] `curl -u a:demo` lascia visibile la password: `a:` sembra un disco. `sshpass -p 1234` la lascia visibile perché sembra una porta. Interpretare le opzioni dei programmi più comuni.
- [ ] L'indirizzo di MalwareBazaar contiene la chiave nel percorso: nasconderla sempre.
- [ ] Nomi di minacce e di regole YARA non passano dalla pulizia: potrebbero contenere il nome utente o del PC.
- [ ] `ActionText.action` finisce nel testo prodotto da `Debug` e `Serialize`, con percorsi e comandi reali. Sostituirla con la posizione dell'azione in `Finding.actions`.

**Frasi non vere in tutti i casi**
- [ ] `recurring_detection`: "ha bloccato" diventa "ha rilevato".
- [ ] `yara_match`: "somiglia a programmi malevoli noti" diventa "corrisponde a una regola che descrive programmi sospetti".
- [ ] `autostart_hidden_*`: la frase vale solo per un comando nascosto o che scarica. Per un indirizzo passato a `mshta`, `wscript` o `cscript` serve una frase propria.
- [ ] `suspicious_powershell`: descrivere le opzioni del comando, senza affermare che il codice sia stato eseguito.

**Prestazioni**
- [ ] `redact.rs`: nomi molto lunghi con parole chiave ripetute fanno rileggere lo stesso testo molte volte. Limitare l'ingresso prima dell'analisi.
- [ ] `explain.rs`: il riassunto rilegge tutti gli indizi per ogni indizio.

La richiesta all'AI usa gli stessi testi: queste correzioni valgono anche per lei.

## Scartati

- Indici, regole compilate e file temporanei alterati da un altro programma: stanno in una cartella che solo il servizio può scrivere.
- Elenco semplice troncato di netto sopra la metà del precedente: danno minimo, si corregge il giorno dopo.
- Oltre 100.000 occorrenze in una regola YARA: nessuna regola pubblicata ne ha bisogno.
- Programma di analisi bloccato in scrittura, o oltre i 10 s: lo termina il servizio.
- `go run ./cmd`, che crea un `cmd.exe` non firmato in `Temp`, e la catena agente AI, PowerShell, programma appena compilato: possibili falsi allarmi, da misurare durante l'osservazione prima di indebolire le regole.

Al primo agente spettano invece: percorsi con `..`, barre doppie e punti finali, processi già attivi all'avvio, un solo evento per rilevamento di Defender.
