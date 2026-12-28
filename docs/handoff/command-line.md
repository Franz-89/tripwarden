# Riga di comando: cosa c'è e come collegarlo

Per chi lavora su `crates/tripwarden` e `crates/tripwarden-cli`. La libreria è collegata al programma: per chi usa i comandi c'è [docs/command-line.md](../command-line.md). `scan` è nella libreria ma **non è collegato**: il servizio non è pronto, e `tripwarden scan` dice che non è disponibile ed esce con 1.

## Cosa offre la libreria

- `parse(args)` / `handles(nome)`: argomenti di `status`, `findings`, `check`, `show`, `dismiss`, `act`, `undo`, `history`, `quarantine`, `restore`, `delete`, `ignore`, `ignored`, `unignore`, `set`, `watch`, `scan` e di `help`. I messaggi d'errore di oggi sono rimasti uguali.
- `run(invocation, connect, around, out)`: esegue i comandi con `--json`, `watch` e `scan` (questi due anche senza `--json`). Restituisce `None` per i comandi a testo, che restano di `tripwarden`.
- `write_usage_error`, `write_help`, `Exit`, `Failure`, `FailOn`, `check_exit`, `SystemClock`.
- Il tratto `Link` con `LinkError`: sostituisce quello di `client.rs`.
- Il tratto `Tree` con `StdTree`: i file e le cartelle che `scan` percorre. `Tree::on_network` dice che un percorso è in rete: di suo risponde sempre no.
- Il testo per le persone: `shown` con `NAME_CHARS` e `COMMAND_CHARS`, `sentence`, `finding_line`, `follow` con `Followed`. Le date sono in `tripwarden-core`: `Timestamp::rfc3339` e `Timestamp::utc_text`.

## Come è collegata

- `crates/tripwarden/src/client.rs`: `Connection` avvolge il `Client` di `tripwarden-win` e ne implementa `Link` (il tratto e il tipo sono di altri crate, quindi serve l'involucro).
- `main.rs`: `help` e i comandi di `handles` vanno a `parse`; `run` scrive il JSON e `watch`, il resto è testo (`commands::perform`).

## Da collegare in `tripwarden`

Copie da togliere (la versione della libreria è quella da tenere):

- `commands.rs`: `shown`, `invisible`, `SPACES`, `NAME_CHARS`, `COMMAND_CHARS` e `sentence`, con i loro test. `shown` e `sentence` sono identiche.
- `client.rs`: `write_finding` diventa `finding_line`; il ciclo di `check` che segue il controllo diventa `follow`, che chiede da sé `LastCheck` quando serve. I suoi errori non hanno il prefisso "the service refused: ".
- `service/log.rs`: `date` diventa `Timestamp::utc_text`. Unica differenza: fuori dagli anni da 0 a 9999 scrive "unknown time".

Comportamenti che la libreria ha già e i comandi a testo no:

- `LinkError::NotTheService`: `connect_error` e `link_error` devono darlo per `ClientError::NotTheService`; `text_failure` e `connect_for_text` a quel punto servono solo per il messaggio.
- `history`, `quarantine` e `ignored` a testo, con la lista tagliata, devono uscire con 7. In `check`, `check_exit` ora dà da sé 7 per una lista tagliata.
- `undo` a testo dice "there is no run" anche quando la cronologia è tagliata: in quel caso deve dire che non ha potuto leggerla e uscire con 7.
- `findings --fail-on` e `check --fail-on` a testo: se la lista fallisce dopo una segnalazione che conta, il codice deve essere 6.
- `main.rs` cerca `-h` e `--help` di `scan` in tutti gli argomenti, anche dopo `--`.

## Da provare su Windows

- `tripwarden status --json` e `show --json` in PowerShell 5.1, PowerShell 7 e cmd, con percorsi non ASCII: con la console in qualsiasi codepage l'uscita è ASCII.
- `$LASTEXITCODE` / `%ERRORLEVEL%` con servizio fermo (4), terminale non elevato (2), elevato.
- Il pipe negato a un utente e un servizio di versione diversa: `connection_refused` e `version_mismatch`, non `connection_lost`.
- Ctrl+C in `watch` e in `check --json`, una e due volte; chiusura della finestra.
- Uscita chiusa: `tripwarden watch --json | Select-Object -First 1` e `... | more`. `watch` se ne accorge solo alla riga successiva; controllare che `ERROR_NO_DATA` arrivi come `BrokenPipe` e che non ci siano panic.
- `watch` mentre il servizio si riavvia (`tripwarden stop`, `start`).
- `watch` durante molti eventi: il servizio chiude chi legge piano (`TooMuchNews`); deve ricollegarsi e rielencare senza martellare.

## `scan`

`tripwarden scan <percorso>... [--recursive] [--all] [--limit <n>] [--fail-on found] [--json]` è tutto nella libreria, testo compreso. Manda un `Request::ScanFile` alla volta sulla stessa connessione; se il servizio risponde `Busy` riprova con attese crescenti (da 0,1 a 2 s) per un minuto. Cammina le cartelle con i diritti di chi lo lancia. Un errore del servizio su un file (`Internal`, `TooLarge`) non ferma la scansione.

### Cosa serve in `tripwarden` perché funzioni

1. **Attesa nel client:** una richiesta può aspettare in coda fino a 30 minuti e poi avere 5 minuti di lettura: `wait_for(&Request::ScanFile)` deve superare i 35 minuti. Oggi 120 s: la scansione finirebbe con `connection_lost`.
2. **Attesa nel servizio:** `time_to_act` non ha un caso per `ScanFile`, quindi `longest_answer` non dà nulla e il pipe aspetta troppo poco. Anche qui oltre 35 minuti; 8 connessioni in attesa contano nel limite del pipe.
3. **Risposte in attesa:** il motore ne tiene una sola (`waiting: Option<(u64, SyncSender<Response>)>`). Un secondo `ScanFile`, o un'azione, la sovrascrive e il primo riceve `Busy`. Ne servono fino a 9 (8 file e un'azione).
4. **Quarantena proposta:** prima di `core.analyzed(analysis, ..)`, se `analysis.known` c'è o ci sono corrispondenze YARA, leggere i dati del file e passarli a `core.observe` come evento `FileFacts`: solo così la segnalazione propone la quarantena.
5. Il thread di analisi riprova i file persi mentre l'analizzatore era in pausa: un risultato in ritardo per lo stesso percorso risponderebbe a una richiesta. È lo stesso file, quindi è stato lasciato così.

### La corsa che resta nel percorso delle cartelle

La libreria guarda una cartella, e quelle che vi portano da quella indicata, subito prima e subito dopo averla aperta, e di nuovo prima di ogni suo file. Resta possibile scambiarla e rimetterla a posto fra due sguardi, e scambiarla mentre il servizio legge un file, che apre per nome. La prima si chiude in chi ospita: un `Tree` il cui `list` apre la cartella con `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, senza `FILE_SHARE_DELETE`, controlla gli attributi dall'handle, fallisce se non è una cartella normale e tiene l'handle dentro `Entries`. La libreria usa solo `std` e non è stata provata su Windows, quindi non lo fa.

`on_network`: per le unità mappate serve un `Tree` che avvolga `StdTree` e risponda con `GetDriveTypeW`.

### Da provare su Windows

- Una cartella scambiata con una junction mentre la scansione gira: deve comparire "folder not listed ... no longer the folder that was found".

- `scan` di un file e di una cartella con un EICAR composto al momento, con il vero analizzatore e Defender; il numero di segnalazione che apre `show`.
- Junction, symlink a file e a cartella, cartella montata: contati e non seguiti (`StdTree` usa `is_symlink`).
- OneDrive e altre cartelle con attributo reparse che non sono link: oggi **non vengono elencate** (contano come non esaminate). Se è troppo, decidere quali tag si possono attraversare. Un file solo online deve risultare non esaminato con la frase del servizio.
- Nomi con punto o spazio finale (`StdTree` apre con `\\?\`), percorsi oltre 260 caratteri, `scan C:\`, `scan .`, `scan D:file`.
- Un'unità di rete mappata ha una lettera e il servizio deve rifiutarla: la libreria giudica solo la scrittura.
- `scan "C:\cartella\"` in cmd (la barra prima delle virgolette) e i caratteri jolly, che né cmd né PowerShell espandono.
- Ctrl+C durante una risposta lunga e durante le attese per `Busy`.
- Tempo reale per 1.000 file (stima in [docs/command-line.md](../command-line.md): da 1 a 5 minuti).
