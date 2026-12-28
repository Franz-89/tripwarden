# Riga di comando: cosa c'è e come collegarlo

Per chi lavora su `crates/tripwarden` e `crates/tripwarden-cli`. La libreria è collegata al programma: per chi usa i comandi c'è [docs/command-line.md](../command-line.md). `scan` è nella libreria ma **non è collegato**: il servizio non è pronto, e `tripwarden scan` dice che non è disponibile ed esce con 1.

## Cosa offre la libreria

- `parse(args)` / `handles(nome)`: argomenti di `status`, `findings`, `check`, `show`, `dismiss`, `act`, `undo`, `history`, `quarantine`, `restore`, `delete`, `ignore`, `ignored`, `unignore`, `set`, `watch`, `scan` e di `help`. I messaggi d'errore di oggi sono rimasti uguali.
- `run(invocation, connect, around, out)`: esegue i comandi con `--json`, `watch` e `scan` (questi due anche senza `--json`). Restituisce `None` per i comandi a testo, che restano di `tripwarden`.
- `write_usage_error`, `write_help`, `Exit`, `Failure`, `FailOn`, `check_exit`, `SystemClock`.
- Il tratto `Link` con `LinkError`: sostituisce quello di `client.rs`.
- Il tratto `Tree` con `StdTree`: i file e le cartelle che `scan` percorre.

## Come è collegata

- `crates/tripwarden/src/client.rs`: `Connection` avvolge il `Client` di `tripwarden-win` e ne implementa `Link` (il tratto e il tipo sono di altri crate, quindi serve l'involucro).
- `main.rs`: `help` e i comandi di `handles` vanno a `parse`; `run` scrive il JSON e `watch`, il resto è testo (`commands::perform`).

## Da sistemare nella libreria

- `LinkError::Denied` non distingue un pipe negato da un pipe che non è del servizio: `watch` e `--json` dicono solo "refused this program".
- `history`, `quarantine`, `ignored` e `findings` senza `--fail-on`, con `--json`, escono con 0 anche se la lista è tagliata; a testo escono con 7.
- La riga di `watch` a fine controllo dà il numero dei file da analizzare come esatto: è un limite inferiore ("at least").

## Da provare su Windows

- `tripwarden status --json` e `show --json` in PowerShell 5.1, PowerShell 7 e cmd, con percorsi non ASCII: con la console in qualsiasi codepage l'uscita è ASCII.
- `$LASTEXITCODE` / `%ERRORLEVEL%` con servizio fermo (4), terminale non elevato (2), elevato.
- Il pipe negato a un utente e un servizio di versione diversa: `connection_refused` e `version_mismatch`, non `connection_lost`.
- Ctrl+C in `watch` e in `check --json`, una e due volte; chiusura della finestra.
- Uscita chiusa: `tripwarden watch --json | Select-Object -First 1` e `... | more`. `watch` se ne accorge solo alla riga successiva; controllare che `ERROR_NO_DATA` arrivi come `BrokenPipe` e che non ci siano panic.
- `watch` mentre il servizio si riavvia (`tripwarden stop`, `start`).
- `watch` durante molti eventi: il servizio chiude chi legge piano (`TooMuchNews`); deve ricollegarsi e rielencare senza martellare.

## `scan`

`tripwarden scan <percorso>... [--recursive] [--all] [--limit <n>] [--fail-on found] [--json]` è tutto nella libreria, testo compreso. Manda un `Request::ScanFile` alla volta sulla stessa connessione; se il servizio risponde `Busy` riprova con attese crescenti (da 0,1 a 2 s) per un minuto. Cammina le cartelle con i diritti di chi lo lancia.

### Cosa serve in `tripwarden` perché funzioni

1. **Attesa nel client:** `wait_for(&Request::ScanFile)` deve superare i 5 minuti che il servizio si prende prima di rispondere `GaveUp`. Oggi 120 s: la scansione finirebbe con `connection_lost`.
2. **Attesa nel servizio:** `time_to_act` non ha un caso per `ScanFile`, quindi `longest_answer` non dà nulla e il pipe aspetta troppo poco. Anche qui oltre 5 minuti; 8 connessioni in attesa contano nel limite del pipe.
3. **Risposte in attesa:** il motore ne tiene una sola (`waiting: Option<(u64, SyncSender<Response>)>`). Un secondo `ScanFile`, o un'azione, la sovrascrive e il primo riceve `Busy`. Ne servono fino a 9 (8 file e un'azione).
4. **Quarantena proposta:** prima di `core.analyzed(analysis, ..)`, se `analysis.known` c'è o ci sono corrispondenze YARA, leggere i dati del file e passarli a `core.observe` come evento `FileFacts`: solo così la segnalazione propone la quarantena.
5. Il thread di analisi riprova i file persi mentre l'analizzatore era in pausa: un risultato in ritardo per lo stesso percorso risponderebbe a una richiesta. È lo stesso file, quindi è stato lasciato così.

### Da provare su Windows

- `scan` di un file e di una cartella con un EICAR composto al momento, con il vero analizzatore e Defender; il numero di segnalazione che apre `show`.
- Junction, symlink a file e a cartella, cartella montata: contati e non seguiti (`StdTree` usa `is_symlink`).
- OneDrive e altre cartelle con attributo reparse che non sono link: oggi **non vengono elencate** (contano come non esaminate). Se è troppo, decidere quali tag si possono attraversare. Un file solo online deve risultare non esaminato con la frase del servizio.
- Nomi con punto o spazio finale (`StdTree` apre con `\\?\`), percorsi oltre 260 caratteri, `scan C:\`, `scan .`, `scan D:file`.
- Un'unità di rete mappata ha una lettera e il servizio deve rifiutarla: la libreria giudica solo la scrittura.
- `scan "C:\cartella\"` in cmd (la barra prima delle virgolette) e i caratteri jolly, che né cmd né PowerShell espandono.
- Ctrl+C durante una risposta lunga e durante le attese per `Busy`.
- Tempo reale per 1.000 file (stima in [docs/command-line.md](../command-line.md): da 1 a 5 minuti).
