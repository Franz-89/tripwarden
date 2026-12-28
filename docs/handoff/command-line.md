# Riga di comando: cosa c'è e come collegarlo

Per chi lavora su `crates/tripwarden` e `crates/tripwarden-cli`. La libreria è collegata al programma, `scan` compreso: per chi usa i comandi c'è [docs/command-line.md](../command-line.md).

## Cosa offre la libreria

- `parse(args)` / `handles(nome)`: argomenti di `status`, `findings`, `check`, `show`, `dismiss`, `act`, `undo`, `history`, `quarantine`, `restore`, `delete`, `ignore`, `ignored`, `unignore`, `set`, `watch`, `scan` e di `help`. I messaggi d'errore di oggi sono rimasti uguali.
- `run(invocation, connect, around, out)`: esegue i comandi con `--json`, `watch` e `scan` (questi due anche senza `--json`). Restituisce `None` per i comandi a testo, che restano di `tripwarden`.
- `write_usage_error`, `write_help`, `Exit`, `Failure`, `FailOn`, `check_exit`, `SystemClock`.
- Il tratto `Link` con `LinkError`: sostituisce quello di `client.rs`.
- Il tratto `Tree` con `StdTree`: i file e le cartelle che `scan` percorre. `Tree::on_network` dice che un percorso è in rete: di suo risponde sempre no.
- Il testo per le persone: `shown` con `NAME_CHARS` e `COMMAND_CHARS`, `sentence`, `finding_line`, `follow` con `Followed`. Le date sono in `tripwarden-core`: `Timestamp::rfc3339` e `Timestamp::utc_text`.

## Come è collegata

- `crates/tripwarden/src/client.rs`: `Connection` avvolge il `Client` di `tripwarden-win` e ne implementa `Link` (il tratto e il tipo sono di altri crate, quindi serve l'involucro). `GivesWay` lo avvolge a sua volta: l'attesa di un `ScanFile` cede a Ctrl+C, e risponde `Busy`, che `scan` legge come interruzione.
- `main.rs`: `help` e i comandi di `handles` vanno a `parse`; `run` scrive il JSON, `watch` e `scan`, il resto è testo (`commands::perform`).
- `src/host.rs`: il `Tree` di `scan` (`on_network` con `winpath::is_local`; la cartella è tenuta solo mentre se ne leggono i nomi, i primi 100.000) e `real_paths`: il comando segue le junction con i diritti di chi lo lancia e scrive i percorsi per esteso.
- Servizio: non segue junction né link simbolici (`actions::open_unredirected`). `service/paths.rs` scrive i nomi lunghi sul thread del pipe; il thread di analisi tiene aperto il file chiesto finché non ha finito (`hold`), così Defender e i fatti, che lo aprono per nome, arrivano allo stesso, e scarta il verdetto se il file è cambiato. Il pipe dà 12 connessioni agli amministratori e 4 agli altri (`service/pipe.rs`, `limits`).
- I file visti dagli eventi, che nessuno ha chiesto, si leggono seguendo i link uno per uno e solo verso dischi di questo PC; il risultato porta il percorso dell'evento, non quello reale. Un disco locale montato in una cartella viene letto solo per questi file: `scan` lo tratta come una junction (un utente può crearne una uguale), e il suo contenuto si scansiona dalla lettera del disco.
- Chi chiede un file e se ne va (connessione chiusa, Ctrl+C) perde la richiesta: il pipe tiene una lettura aperta mentre aspetta la risposta (`Handler::handle_leaving`, `Leaving`) e il thread del core chiama `cancel_scan`. Chi manda altri 4 KB senza aspettare la risposta di uno `ScanFile` viene scollegato.

## Collegato nel programma

- `FileFacts::real_path` viene da `tripwarden_win::real_path_of`: `GetFinalPathNameByHandleW` sull'handle tenuto da `open_followed` (`Reached::file`), mai dal percorso con cui è stato raggiunto. Lo riempiono le due letture di `facts_worker.rs` (anche quando i dati ricordati si rimandano: una cartella rinominata lascia il file com'era) e `WindowsTools::facts` del servizio. Resta vuoto se è uguale al percorso dell'evento (maiuscole a parte), se il file non è stato raggiunto o si è spostato, o se il servizio teneva solo la cartella. Un volume senza lettera porta `\\?\Volume{...}`: la quarantena non viene proposta.
- La quarantena risponde `Redirected` dove un link sta tra le cartelle del percorso. `show` scrive `really at:` e, sotto l'azione di quarantena, `seen as`.
- `FolderUnread`: per le cartelle di avvio in `monitor.rs` (`apply_folders`), per quelle dei collegamenti in `places/reader.rs` (`folders_read`). Subito quando si supera un limite di numero o la cartella è tenuta o negata; quando manca solo il tempo, dopo tre letture di fila non finite. Una cartella in rete, su un disco che manca o dietro un link resta solo nello stato. `removed` arriva quando la cartella sta di nuovo in una lettura sola (la fine di un giro in più volte non basta) e alla prima lettura intera di ogni esecuzione, per chiudere quanto detto in una precedente: per una cartella mai detta il core non fa niente.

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

### Da provare su Windows

- Con il servizio vero: `scan` di un file e di una cartella con un EICAR composto al momento, con l'analizzatore, le liste e Defender; il numero di segnalazione che apre `show`, con la quarantena proposta.
- Junction, symlink a file e a cartella, cartella montata: contati e non seguiti (`StdTree` usa `is_symlink`).
- OneDrive e altre cartelle con attributo reparse che non sono link: oggi **non vengono elencate** (contano come non esaminate). Se è troppo, decidere quali tag si possono attraversare. Un file solo online deve risultare non esaminato con la frase del servizio.
- Nomi con punto o spazio finale (`StdTree` apre con `\\?\`), percorsi oltre 260 caratteri, `scan C:\`, `scan .`, `scan D:file`.
- Un'unità di rete mappata, un `subst` verso una condivisione e un link a una condivisione: devono risultare in rete o rifiutati.
- `scan "C:\cartella\"` in cmd (la barra prima delle virgolette) e i caratteri jolly, che né cmd né PowerShell espandono.
- Ctrl+C durante una risposta lunga e durante le attese per `Busy`.
- Tempo reale per 1.000 file (stima in [docs/command-line.md](../command-line.md): da 1 a 5 minuti).
