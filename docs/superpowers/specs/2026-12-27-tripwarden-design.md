# Tripwarden: documento di progetto

Data: 2026-12-27. Stato: approvato dall'utente, con la richiesta all'AI sviluppata per ultima.

Legenda: **[Utente]** = deciso dall'utente. **[Proposta]** = scelta di chi scrive, correggibile. Dove non è indicato, è una proposta.

## 1. Intento

Un antimalware gratuito, leggero e veloce. **[Utente]** Gli antivirus comuni controllano ogni file aperto e pesano sul processore; Tripwarden controlla invece i pochi punti da cui un malware deve quasi sempre passare: avvii automatici, impostazioni di Defender, comandi nascosti, programmi sconosciuti avviati da cartelle insolite.

Il suo valore sta nel **collegare gli indizi e spiegarli**, come farebbe un analista: un singolo segnale debole non dice nulla, tre segnali dallo stesso programma in un minuto sì.

Affianca Microsoft Defender, non lo sostituisce. È pensato prima per i PC dell'utente, poi per chiunque.

## 2. Obiettivi

| Obiettivo | Come si verifica |
|---|---|
| Leggero a riposo: meno dell'1% di un core logico e meno di 100 MB di memoria privata, servizio e icona insieme | Media su 30 minuti senza attività dell'utente |
| Leggero sotto carico: una compilazione Rust completa rallenta al massimo del 2% | 5 compilazioni con e 5 senza Tripwarden, alternate, confronto delle mediane |
| Veloce ad avvisare: entro 10 s dall'ultimo indizio necessario | Scenari della sezione 11. L'analisi YARA è esclusa: può alzare il livello in un secondo momento |
| Rileva tutti gli scenari della sezione 11 | Prove simulate in una macchina virtuale |
| Pochi falsi allarmi: al massimo uno a settimana su un PC usato per sviluppare | Due settimane in sola osservazione, prima di abilitare le azioni |
| `Controlla ora` termina entro 60 s | Mediana di 5 esecuzioni sul banco di prova |
| Ogni azione si può annullare, tranne la chiusura dei processi | Test per ogni azione della sezione 8 |

Banco di prova: Windows 10 Pro 19045, 12 processori logici, SSD SATA. Sistemi supportati: Windows 10 (22H2) e 11, x64.

## 3. Cosa non fa

**Fuori dalla prima versione:** driver nel kernel, blocco dei programmi prima dell'avvio, file esca contro i ransomware, controllo dell'accesso alle password dei browser, filtro della rete, versione Mac, ARM64, lingue oltre a italiano e inglese.

**Da fare prima della pubblicazione:** installer, aggiornamenti del programma, firma digitale, pagina del progetto.

**Non deve mai diventare:**
- un programma che spaventa per far cliccare o gonfia i numeri;
- un programma che elimina qualcosa in modo definitivo senza conferma;
- un programma che invia dati senza che l'utente veda e approvi il testo esatto;
- un secondo antivirus che analizza ogni file aperto.

**Limiti da dichiarare nell'interfaccia e nel README:** reagisce in pochi secondi, quindi un programma malevolo può agire prima dell'avviso; un malware con privilegi di amministratore può fermarlo, e la conferma di amministratore di Windows a volte si può aggirare; non sostituisce backup e aggiornamenti.

## 4. Approcci considerati

| | Pro | Contro |
|---|---|---|
| A. Scanner su richiesta | Nessun consumo a riposo | Non si accorge di nulla finché non lo si avvia; dipende dalle firme |
| **B. Sentinella che reagisce ai cambiamenti** | Leggera, vede i comportamenti, spiega | Non blocca prima dell'avvio |
| C. Antivirus completo al posto di Defender | Può bloccare tutto | Driver firmato, programma Microsoft per produttori, costo alto sul processore |

**Scelta: B, con la scansione su richiesta di A come pulsante `Controlla ora`. [Utente]**

## 5. Struttura

Workspace Cargo in Rust, licenza `MIT OR Apache-2.0`.

| Crate | Contenuto | Sistema |
|---|---|---|
| `tripwarden-core` | Tipi condivisi: eventi, fatti sui file, segnalazioni, azioni; formato di registrazione degli eventi | Tutti |
| `tripwarden-rules` | Regole, correlazione, livello di rischio | Tutti |
| `tripwarden-intel` | Elenchi di impronte di malware noti: lettura, indice compatto, aggiornamento | Tutti |
| `tripwarden-scan` | Analisi di un singolo file: impronta, struttura dell'eseguibile, regole YARA | Tutti |
| `tripwarden-explain` | Spiegazione per l'utente, rapporto, oscuramento dei dati personali, richiesta all'AI | Tutti |
| `tripwarden-replay` | Programma da terminale che riesegue eventi registrati e mostra le segnalazioni | Tutti |
| `tripwarden-win` | Raccolta degli eventi, firme digitali, inventario di `Controlla ora`, azioni | Windows |
| `tripwarden` | Servizio, comandi da terminale, canale con l'interfaccia | Windows |
| `tripwarden-ui` | Icona, notifiche, finestra | Windows |

I crate "Tutti" non contengono chiamate a Windows, non presumono il separatore di percorso del sistema su cui girano e non leggono l'orologio: l'ora arriva con gli eventi. Così si sviluppano e si provano su un Mac con eventi registrati.

**Tre processi, per leggerezza e sicurezza:**
1. **Servizio** con privilegi di sistema: raccoglie, collega, esegue le azioni. Non apre mai file sospetti per interpretarli.
2. **Analizzatore**: processo separato con privilegi minimi, creato solo quando c'è un file da analizzare e chiuso dopo 30 s senza lavoro. Un file costruito per attaccare l'analizzatore non raggiunge il servizio, e la memoria di YARA non pesa a riposo. Limiti per file: 64 MB, 10 s, 300 MB di memoria. Oltre i limiti l'esito è "non analizzato", mai "pulito".
3. **Interfaccia** con i privilegi dell'utente.

Interfaccia e servizio parlano tramite una named pipe locale. Senza privilegi si può solo leggere lo stato e avviare `Controlla ora`. Ogni richiesta che cambia qualcosa (mettere in quarantena, ignorare, ripristinare, fermare) passa da un piccolo processo avviato con la conferma di amministratore di Windows. Una richiesta indica una segnalazione esistente, mai un file a piacere.

Un malware senza privilegi può comunque chiudere l'icona. Il servizio se ne accorge, la riavvia e lo annota: le segnalazioni non si perdono.

## 6. Raccolta degli eventi

| Cosa | Come | Costo |
|---|---|---|
| Avvio e fine dei processi, con riga di comando e processo padre | Sessione ETW di sistema | Basso, proporzionale ai processi |
| Script PowerShell sospetti | Registri eventi di Windows PowerShell e di PowerShell 7 (4104) | Quasi nullo |
| Avvisi e impostazioni di Defender | Registro eventi di Defender (1116, 1117, 5001, 5007) | Quasi nullo |
| Chiavi di avvio automatico, Winlogon, esclusioni di Defender | Notifica di modifica del registro di Windows | Nullo a riposo |
| Attività pianificate, cartelle di esecuzione automatica | Notifica di modifica delle cartelle | Nullo a riposo |
| Nuovi servizi, sottoscrizioni WMI permanenti | Registri eventi (7045, 5861) | Quasi nullo |

- Le notifiche del registro di Windows non dicono chi ha fatto la modifica. Si confronta lo stato prima e dopo, e si indicano come *probabili* i processi attivi in quel momento, mai come certi.
- Di norma Windows registra solo gli script che considera già sospetti. La registrazione completa è un'opzione, spenta all'inizio e spiegata all'utente.
- Si esaminano solo i programmi che **si avviano** o che compaiono in un avvio automatico, mai ogni file creato. Prima i controlli che costano poco (percorso, provenienza da Internet, cartella nascosta), poi firma e impronta SHA-256 a bassa priorità. YARA parte solo se il programma ha già almeno un indizio medio, oppure da `Controlla ora`. I risultati si conservano finché il file non cambia.
- Se gli eventi arrivano troppo in fretta, si contano quelli persi e l'interfaccia lo mostra. Nessuna perdita in silenzio.

**Rischio principale:** costo e completezza della sessione ETW, compresa la riga di comando dei processi brevissimi. La prima fase realizza solo la raccolta con firma e impronta (`tripwarden record`) e la misura, prima di fissare il formato degli eventi e di affidare lavoro al Mac. Se gli obiettivi non si raggiungono, si torna dall'utente prima di proseguire.

## 7. Regole e livelli

Ogni regola produce un **indizio** con un peso. Gli indizi si sommano quando riguardano lo stesso programma, i suoi discendenti o lo stesso file, entro 10 minuti. Per gli avvii automatici il legame è il file indicato, senza limite di tempo.

Un gruppo parte dal programma sconosciuto più in alto nella catena e non risale mai oltre: Esplora file, terminali, editor, agenti AI, servizi e attività pianificate non uniscono tra loro i programmi che avviano. La stessa regola conta una sola volta per gruppo.

| Livello | Quando | Effetto |
|---|---|---|
| Informazione | Un indizio debole | Solo nella cronologia |
| Da controllare | Più indizi deboli o uno medio | Icona cambiata, nessuna notifica |
| Rischio alto | Un indizio forte, oppure uno medio insieme a un'altra regola | Notifica |

| Regola | Peso |
|---|---|
| Defender disattivato senza che un altro antivirus lo abbia sostituito, oppure esclusione ampia: un intero disco, `Users`, `Windows`, `ProgramData`, estensioni eseguibili o di script | Forte |
| Esclusione limitata a una cartella o a un programma | Debole |
| File riconosciuto come malware da Defender su richiesta o da un elenco di impronte | Forte |
| Programma che imita un nome di Windows fuori dalla sua cartella | Forte |
| Documento o lettore PDF che avvia un interprete di script | Forte |
| Avvio automatico di un interprete con comando nascosto o codificato | Forte |
| Strumento di Windows spesso abusato (`AddInProcess`, `RegAsm`, `InstallUtil`) avviato da un programma non firmato | Medio |
| Avvio automatico di un programma non firmato in una cartella scrivibile dall'utente | Medio |
| PowerShell nascosto, codificato o che scarica ed esegue | Medio |
| Regola YARA corrispondente | Secondo la regola, al massimo medio |
| Programma non firmato avviato da cartella temporanea, nascosta o dei download | Debole |
| Stessa minaccia bloccata da Defender 3 volte in 30 giorni: qualcosa la rilancia | Forte |

- Termini, condizioni esatte, formazione dei gruppi e azioni sono nelle [definizioni delle regole](../../rules.md).
- Le regole stanno in una tabella separata dal motore; i pesi si tarano durante l'osservazione.
- Strumenti di sviluppo e agenti AI producono di continuo programmi non firmati e comandi insoliti. Non ricevono un'esenzione generale, che un malware potrebbe sfruttare: gli indizi deboli restano deboli.
- `Ignora` vale per quella regola e quel file con quella impronta, oppure per una cartella scelta dall'utente. Una cartella ignorata non copre mai le regole forti.
- Un fatto mancante (file già sparito, firma non leggibile) è "sconosciuto": non vale né come prova né come assoluzione.

## 8. Azioni

`Annulla le modifiche e metti in quarantena` esegue, dopo aver mostrato l'elenco:
1. termina i processi coinvolti;
2. sposta i file in quarantena, in una forma che non si può eseguire, leggibile solo dal sistema;
3. rimuove gli avvii automatici creati, salvandone una copia;
4. rimuove le esclusioni aggiunte a Defender e lo riattiva. Sui PC gestiti da un'organizzazione può non riuscire: in quel caso lo dice.

- Ogni azione si annulla dalla cronologia, tranne la chiusura dei processi. La quarantena non si svuota da sola.
- Mai toccati: file con firma Microsoft valida, contenuto di `C:\Windows`, processi critici. Se un malware usa uno strumento di Windows, si termina il processo ma il file resta.
- Se un passo fallisce, gli altri proseguono e il risultato lo dice chiaramente.
- Nella prima versione nessuna azione è automatica: serve sempre una conferma.

## 9. Elenchi, rete e AI

- **Defender su richiesta:** per un file sospetto si chiede un'analisi al motore di Defender già presente, ignorando le esclusioni. Funziona subito, senza registrazioni. Comportamento ed eventuali limiti da verificare nella prima fase.
- **Impronte, facoltative:** MalwareBazaar di abuse.ch, con chiave gratuita personale dell'utente. **YARA:** motore YARA-X, regole di YARA Forge. Elenchi e regole si scaricano sul PC, non si ridistribuiscono nel repository. Prima dell'uso si verificano licenze e condizioni.
- Un aggiornamento al giorno, via HTTPS. Un elenco vuoto, troncato o illeggibile non sostituisce mai quello valido. Senza rete o senza chiave tutto il resto funziona.
- **AI facoltativa, spenta all'inizio.** Per un caso dubbio l'interfaccia prepara un testo con gli indizi, lo mostra e lo invia solo dopo un clic, tramite un programma da terminale già installato dall'utente (Claude, Codex o Gemini). Gira con i privilegi dell'utente, mai dal servizio.
- Il testo non contiene file o documenti. Nome utente, nome del PC, indirizzi email e possibili chiavi sono sostituiti da segnaposto.
- Il testo può contenere frasi scritte dal malware per ingannare l'AI. Per questo la risposta è **solo un parere**: non avvia azioni, non abbassa il livello di rischio e non aggiunge esclusioni. Si offrono solo i programmi in cui strumenti e accesso ai file si possono disattivare in modo verificato; per gli altri c'è `Copia testo`.

## 10. Interfaccia

Icona nell'area di notifica, notifica solo per il rischio alto, una finestra con stato, segnalazioni, cronologia e `Controlla ora`.

```
Rischio alto                                     oggi, 18:48
Un programma ha detto a Defender di ignorare tutti i file .exe
e 30 secondi dopo ha creato un avvio automatico.

  18:48:04  setup.exe (non firmato, da Download) si avvia
  18:48:09  Defender: esclusa l'estensione .exe
  18:48:39  Nuovo avvio automatico: updater.exe

[Annulla le modifiche e metti in quarantena] [Dettagli] [Ignora]
```

Frasi semplici, dettagli tecnici a richiesta. `Controlla ora` esamina avvii automatici, tutte le attività pianificate, servizi, sottoscrizioni WMI, esclusioni di Defender, processi attivi, estensioni dei browser installate dall'esterno, proxy, file `hosts` e collegamenti dei browser alterati, e trova così anche ciò che esisteva prima dell'installazione. Non analizza l'intero disco.

Gli stessi dati sono disponibili da terminale: `tripwarden status`, `check`, `record`. L'interfaccia grafica arriva per ultima.

## 11. Prove

- **Nessun malware reale**, né nel repository né sui PC di sviluppo. Si usano EICAR, eventi inventati e simulazioni innocue (Atomic Red Team) in una macchina virtuale isolata, ripristinata dopo ogni prova: Hyper-V con la versione di valutazione gratuita di Windows. L'utente la autorizza e attiva Hyper-V se manca.
- **Eventi registrati:** `tripwarden record` salva gli eventi in righe JSON, `tripwarden-replay` li riesegue su qualsiasi sistema. Nel repository entrano solo scenari scritti a mano, senza dati di PC reali.
- I comandi negli scenari sono inerti e usano domini `.invalid`: testi troppo realistici farebbero scattare Defender sul repository stesso. EICAR e simili si compongono durante il test, mai salvati nel repository.

**Scenari obbligatori:** uno per ogni regola media o forte della sezione 7, più:
1. esclusione ampia seguita da avvio automatico;
2. programma non firmato che avvia uno strumento di Windows abusato;
3. file sparito prima dell'analisi;
4. raffica di processi con eventi persi.

**Scenari che non devono dare notifiche:** compilazione Rust e Node, installazione di un programma firmato, aggiornamento di Windows, agente AI che lancia comandi, esclusione di una cartella di progetto.

## 12. Divisione del lavoro

Due agenti Claude, coordinati solo tramite il repository. **[Utente]** L'agente sul Mac riceve le parti che non dipendono da Windows; quello su Windows costruisce il resto e prova tutto sul sistema reale.

| Ordine | Parte | Chi |
|---|---|---|
| 0 | Prototipo della raccolta e misure (sezione 6) | Windows |
| 0 | `tripwarden-core` e `tripwarden-replay`, con scenari di esempio e CI | Windows |
| 1 | Raccolta completa degli eventi | Windows |
| 1 | A. `tripwarden-rules` | Mac |
| 1 | B. `tripwarden-intel` | Mac |
| 2 | C. `tripwarden-scan` | Mac |
| 2 | D. `tripwarden-explain`, con la richiesta all'AI come ultimo passo | Mac |
| 2 | Servizio, `Controlla ora`, azioni | Windows |
| 3 | Interfaccia, prove in macchina virtuale, due settimane di osservazione | Windows |

- Il lavoro sul Mac inizia quando la parte 0 è nel ramo `initial-development`: da lì in poi le parti con lo stesso numero procedono in parallelo.
- La parte 0 fissa tutti i tipi condivisi: eventi, fatti sui file, esito dell'analisi, ricerca delle impronte, segnalazioni, azioni. Così nessuna parte del Mac aspetta un'altra. Ogni campo che può mancare è previsto come "sconosciuto" e il formato ha un numero di versione.
- Un ramo e una PR per passo, verso `initial-development`. Prima di unire una PR del Mac, l'agente su Windows ne esegue i test qui.
- Solo l'agente su Windows modifica `tripwarden-core`. L'altro propone le modifiche con una PR separata.
- Ogni crate comune deve superare i test su Windows e su macOS. Sul Mac i crate Windows sono esclusi dai comandi predefiniti.

## 13. Lasciato a chi costruisce

Struttura interna dei crate, valori numerici dei pesi, formato dell'indice delle impronte, formato della quarantena, librerie, purché mantenute e con licenza compatibile. Da tornare a chiedere all'utente: tutto ciò che invia dati, elimina qualcosa in modo definitivo o cambia ciò che l'utente vede rispetto a questo documento.
