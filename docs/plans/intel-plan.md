# Parte B: piano degli elenchi di malware noti

**Obiettivo:** `crates/tripwarden-intel`. Trasforma l'elenco di impronte SHA-256 di MalwareBazaar in un indice su disco, lo consulta senza caricarlo in memoria e lo aggiorna al massimo una volta al giorno.

**Come è fatto:** tre parti.

- `index`: formato dell'indice, apertura con verifica, ricerca, scelta dell'ultimo valido.
- `list`: lettura dell'elenco scaricato e costruzione dell'indice.
- `update`: quando scaricare, con quale chiave, quando accettare il risultato.

**Dipendenze:** `tripwarden-core`, `sha2` (già nel workspace), `zip` con la sola decompressione deflate.

## Verifiche sulla fonte (2026-12-27)

| Fatto | Fonte |
|---|---|
| Elenco completo: `https://mb-api.abuse.ch/v2/files/exports/<CHIAVE>/sha256_full.txt.zip`, rigenerato ogni ora | [Pagina delle esportazioni](https://bazaar.abuse.ch/export/), [documentazione API](https://abusech-docs.spamhaus.com/api-reference) |
| La chiave è obbligatoria, gratuita ([auth.abuse.ch](https://auth.abuse.ch/)) e sta **nell'indirizzo**, non in un'intestazione | Pagina delle esportazioni |
| Chiave errata: HTTP 401 e un testo JSON | Osservato con una chiave finta |
| Limite: ogni giorno (UTC) fino a 4 volte la dimensione del file, contando anche gli scaricamenti interrotti; oltre, HTTP 429 con `Retry-After` | [Novità dell'API](https://abusech-docs.spamhaus.com/changelog), voci del 12 novembre e 18 dicembre 2026 |
| Testo: commenti con `#`, poi un'impronta esadecimale per riga, fine riga CRLF | Copia archiviata dell'elenco recente, febbraio 2026 |
| Dimensione: circa 39 MB compresso, 68 MB di testo, oltre 1,2 milioni di campioni dichiarati | Archivio di dicembre 2025, [FAQ](https://bazaar.abuse.ch/faq/) |
| Uso gratuito per utenti registrati **senza scopo di lucro**; per uso commerciale può servire un abbonamento. Nessuna licenza CC0 per MalwareBazaar | [Condizioni d'uso](https://abuse.ch/terms-of-use/), 21 ottobre 2026 |

Non verificato, perché serve una chiave vera: il contenuto attuale dell'elenco completo e la risposta a una richiesta valida. La lettura è quindi tollerante su commenti, maiuscole e fine riga.

Conseguenze:

- Ogni utente usa la propria chiave e scarica per sé. Niente elenchi nel repository, niente ridistribuzione.
- L'indirizzo contiene la chiave, quindi è un segreto: non si stampa e non entra negli errori.

## Decisioni

- **Indice:** impronte intere, ordinate, 32 byte ciascuna: 64 MB con 2 milioni. Nessuna impronta abbreviata, quindi nessun falso riscontro.
- **Ricerca:** in memoria solo una tabella con l'inizio di ogni gruppo di impronte (256 KB); ogni ricerca legge un solo blocco dal disco.
- **Apertura:** legge tutto l'indice una volta, a blocchi, e controlla versione, numero, ordine e impronta del contenuto.
- **Costruzione** con memoria limitata: le impronte si dividono in file temporanei per iniziale, poi si ordinano un gruppo alla volta.
- **Nome:** `malware-AAAAMMGG-HHMMSSmmm.twidx`, in UTC, dall'ora ricevuta da chi chiama. Si scrive con un nome provvisorio e si rinomina solo dopo la verifica.
- **Righe non valide:** fino all'1% si saltano e si contano; oltre, l'elenco si rifiuta. Un elenco che finisce a metà di un'impronta è troncato e si rifiuta.
- **Molto più piccolo:** meno della metà del precedente. Si tiene il vecchio e si segnala.
- **Frequenza:** 24 ore dopo uno scaricamento che ha ricevuto dati, anche se fallito, perché conta nel limite del sito. Un'ora dopo un errore senza dati. Dopo un 429, quanto chiede il sito.
- **Chiave rifiutata:** non si riprova con la stessa chiave finché il servizio resta attivo; con una chiave nuova si prova subito.
- **Pulizia:** si eliminano solo indici vecchi e file provvisori creati da questo crate, nella sua cartella.

## Passo 1: indice e lettura dell'elenco

Ramo `intel-index`.

- [x] Formato dell'indice, scrittura e apertura con verifica
- [x] Ricerca con `HashLookup`
- [x] Lettura dell'elenco, compresso o no, e costruzione con memoria limitata
- [x] Casi: vuoto, troncato, righe non valide, disco pieno, indice corrotto, versione diversa
- [x] Prova ripetibile con 2 milioni di impronte: disco, memoria, tempo di ricerca
- [x] Controlli superati e PR aperta

## Passo 2: aggiornamento

Ramo `intel-update`, a partire dal passo 1.

- [ ] Chiave e indirizzo che non si possono stampare
- [ ] Frequenza, conservata tra un avvio e l'altro
- [ ] Sostituzione solo con un indice completo; scelta dell'ultimo valido; pulizia dei vecchi
- [ ] Casi: chiave mancante o rifiutata, rete assente, elenco sospetto, scaricamento interrotto
- [ ] Piano archiviato, controlli superati e PR aperta con il riepilogo di consegna
