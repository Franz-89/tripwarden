# Sesto giro: correzioni alle richieste 38-42

Le richieste dalla 37 alla 42 sono unite in `initial-development`, con il protocollo alla versione 11. Questa è la lista di ciò che ha trovato la revisione, fatta leggendo il codice. Riproduci ogni difetto con un test prima di correggerlo; se uno non è vero, scrivi perché.

Restano valide le regole dei giri precedenti. In più:

- **Le richieste le unisce il primo agente**, dopo le prove su Windows.
- `crates/tripwarden` e `crates/tripwarden-win` restano al primo agente, che collega la riga di comando, la scansione e la lettura delle nuove posizioni.
- Una richiesta per argomento, non impilate quando si può: se una si ferma, le altre vanno avanti.
- Prima di aggiungere funzioni nuove, finisci questa lista.

## A. Scansione su richiesta (41)

1. **Alta. Due file diversi condividono una lettura.** L'uguaglianza di `WinPath` ignora maiuscole e altre differenze che per NTFS contano (`ſetup.exe` e `setup.exe`, cartelle che distinguono le maiuscole): il malware riceve la risposta del file pulito. Unire le richieste, e abbinare il risultato, solo quando il testo del percorso è identico. Lo stesso per la tabella con il numero della segnalazione.
2. Il risultato di una lettura non chiesta (un file riprovato dopo la pausa dell'analizzatore), o di una scaduta, può rispondere a una richiesta successiva. `Output::Analyze` deve dire se la lettura è stata chiesta e portare un numero, che torna con il risultato.
3. Un risultato senza nulla di una lettura chiesta non arriva mai alle regole, nemmeno in ritardo.
4. Rifiutare punti e spazi in fondo a ogni parte del percorso, e i nomi di dispositivo con estensione o cifre in apice (`NUL.txt`, `COM¹`, `CONIN$`). I nomi brevi li risolve chi ospita il servizio.
5. `hash_lists` è vero solo se una lista c'era ed è stata consultata per quel file. Se il file cambia tra l'impronta e l'analisi, ciò che la lista aveva detto non si perde.
6. I cinque minuti contano da quando la lettura può cominciare, non dalla richiesta, con un limite più lungo per l'attesa in coda.

## B. Riga di comando (38 e 42)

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

## C. Nuove posizioni nel servizio (39 e 40)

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

## Consegna

Come i giri precedenti: contesto, prove eseguite sul Mac, che cosa verificare su Windows, che cosa resta aperto.
