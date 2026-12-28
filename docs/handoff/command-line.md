# Riga di comando: cosa c'è e come collegarlo

Per chi lavora su `crates/tripwarden`. Il crate nuovo `crates/tripwarden-cli` è portabile e contiene tutto tranne `scan`; `tripwarden` non è stato toccato, quindi oggi non cambia nulla per chi usa il programma. Per chi lo usa c'è [docs/command-line.md](../command-line.md).

## Cosa offre la libreria

- `parse(args)` / `handles(nome)`: argomenti di `status`, `findings`, `check`, `show`, `dismiss`, `act`, `undo`, `history`, `quarantine`, `restore`, `delete`, `ignore`, `ignored`, `unignore`, `set`, `watch` e di `help`. I messaggi d'errore di oggi sono rimasti uguali.
- `run(invocation, connect, around, out)`: esegue i comandi con `--json` e `watch` (anche senza `--json`). Restituisce `None` per i comandi a testo, che restano di `tripwarden`.
- `write_usage_error`, `write_help`, `Exit`, `Failure`, `FailOn`, `check_exit`, `SystemClock`.
- Il tratto `Link` con `LinkError`: sostituisce quello di `client.rs`.

## Come collegarla

1. `crates/tripwarden/Cargo.toml`: `tripwarden-cli = { path = "../tripwarden-cli" }`.
2. `client.rs`: implementare il `Link` della libreria per `Client` (`ask` con l'attesa di `wait_for(&request)`, che per le azioni è più lunga di 120 s, e `news` con `Client::news`) e togliere il tratto di oggi. Errori:

   | `ClientError` | `LinkError` |
   |---|---|
   | `Io` con `NotFound` (solo nel collegarsi) | `NotRunning` |
   | `NotTheService`, `Io` con `PermissionDenied` | `Denied` |
   | `Frame(FrameError::Version { ours, theirs })` | `VersionMismatch` |
   | tutti gli altri, compresi `Closed`, `Closing`, `TimedOut` | `Lost(one_line(testo))` |

3. `main.rs`: se il primo argomento è `help`, `-h`, `--help` o `handles(nome)`, passare tutto a `parse`:
   - `Ok(Parsed::Help(topic))`: `write_help(topic, stdout)`, ignorando l'errore di uscita chiusa;
   - `Err(error)`: `write_usage_error(&error, stdout)`; se `!error.json`, scrivere anche `error: ...` e una riga "see tripwarden help" su standard error; uscire con 3;
   - `Ok(Parsed::Run(invocation))`: pipe = `invocation.pipe` o `PIPE_NAME`, poi

     ```rust
     let around = Around { elevated: is_elevated(), clock: &SystemClock, interrupted: &|| INTERRUPTED.load(Ordering::SeqCst) };
     match tripwarden_cli::run(&invocation, || connect(&pipe), &around, &mut io::stdout().lock()) {
         Some(Ok(exit)) => ExitCode::from(exit.code()),
         Some(Err(failure)) => { eprintln!("{}", failure.message); ExitCode::from(failure.exit.code()) }
         None => /* testo, come oggi */,
     }
     ```
4. Ctrl+C: il gestore di `check` va installato anche per `check --json` e `watch` (il primo segnale alza il flag, il secondo resta a Windows). La libreria dà già il codice giusto: non va forzato a 1 come fa `run_check`.
5. Comandi solo di `tripwarden` (`record`, `autostarts`, `evaluate`, `run`, `install`, `uninstall`, `start`, `stop`, `service`): il loro `--help` chiama `write_help(Some(nome))`; argomenti sbagliati escono con 3; `install`, `uninstall`, `start`, `stop` senza amministratore escono con 2, come dice il loro aiuto (oggi 1).
6. Codici nei comandi a testo: oggi gli errori sono `String` e l'uscita è sempre 1. Farli diventare `Failure` (messaggi invariati):

   | Caso in `commands.rs` / `client.rs` | Codice |
   |---|---|
   | modifica senza amministratore | 2 |
   | standard input non è una console e manca `--yes` | 3 |
   | risposta diversa da `yes` | 1 |
   | servizio non collegato | 4 (`Failure::from(LinkError)`) |
   | errore del servizio | `Failure::from(ErrorCode).exit` |
   | revisione diversa, segnalazione chiusa, numero che non c'è, nessuna azione, niente da annullare, `CheckTooSoon` | 5 |
   | non tutto fatto, esito sconosciuto, servizio che si ferma | 1 |

7. `--fail-on` a testo: in `list`, ricordare se `fail_on.counts(finding)` è vero per una segnalazione. `findings` esce con 6 se sì, con 7 se la lista è tagliata (cursore che non scende). `check` esce con `check_exit(fail_on, told.as_ref(), trovato, tagliata)`, ma con 1 se interrotto da Ctrl+C. Senza `--fail-on`, `check` finito `Stopped` o `Incomplete` passa da 0 a 7: è voluto, e il testo non cambia. Per `check` la lista a testo mostra solo le `Open`: per il verdetto contare anche le `SetAside`.

## Cosa togliere da `tripwarden`

- In `commands.rs`: `NAMES`, `parse`, `Parsed`, `Task`, `Approval`, `Choice` (usare quelli della libreria: nomi e forma sono gli stessi, `Task` ha in più `Status`, `Findings`, `Check`, `Watch`, che `perform` non riceve o riceve da `main`), e il test degli argomenti.
- In `main.rs`: `USAGE` e la lettura di `status`, `findings`, `check` in `parse_service` (resta `run`).
- In `client.rs`: il tratto `Link` con errori di testo.

Poi aggiornare `crates/tripwarden-cli/tests/help.rs`: legge i nomi dei comandi da `main.rs` e da `NAMES` in `commands.rs` e ne vuole almeno 24.

`commands.rs` e la libreria avranno ancora in comune i controlli prima di una modifica (revisione, segnalazione aperta, numeri): la libreria li ripete perché in JSON non si mostra né si chiede nulla.

## Da provare su Windows

- `tripwarden status --json` e `show --json` in PowerShell 5.1, PowerShell 7 e cmd, con percorsi non ASCII: con la console in qualsiasi codepage l'uscita è ASCII.
- `$LASTEXITCODE` / `%ERRORLEVEL%` con servizio fermo (4), terminale non elevato (2), elevato.
- Il pipe negato a un utente e un servizio di versione diversa: `connection_refused` e `version_mismatch`, non `connection_lost`.
- Ctrl+C in `watch` e in `check --json`, una e due volte; chiusura della finestra.
- Uscita chiusa: `tripwarden watch --json | Select-Object -First 1` e `... | more`. `watch` se ne accorge solo alla riga successiva; controllare che `ERROR_NO_DATA` arrivi come `BrokenPipe` e che non ci siano panic.
- `watch` mentre il servizio si riavvia (`tripwarden stop`, `start`).
- `watch` durante molti eventi: il servizio chiude chi legge piano (`TooMuchNews`); deve ricollegarsi e rielencare senza martellare.

## `scan` (con la prossima PR)

Non c'è ancora: `tripwarden scan <file o cartella>` arriva con la prossima PR, insieme al suo aiuto, al suo JSON e a questa sezione.
