# Messaggi di `Controlla ora`

Contesto: un controllo completo si poteva chiedere e interrompere, ma non aveva un numero né un autore: chiunque poteva interromperlo, subito dopo si poteva richiederlo, e alla fine non si sapeva come fosse andato.

Decisioni:

- L'intervallo minimo è di 5 minuti dall'inizio, per utente; l'amministratore non aspetta. Un controllo dura circa 25 secondi e usa un quarto di un core.
- Si ricordano al massimo 64 utenti in attesa; a posti pieni anche un utente nuovo aspetta, perché molti utenti non possano far dimenticare uno di loro.
- L'identificativo dell'utente (`UserId`) non ha forma serializzata: non può uscire dal servizio.
- La fine e l'ultimo controllo dicono il ruolo di chi l'ha chiesto; "è tuo" si dice solo nelle risposte, che sono per un solo chiamante.
- L'ultimo controllo si chiede con `LastCheck`, senza cambiare `Status`, e resta solo in memoria.
- "Analisi in attesa" è la lunghezza della coda dell'analizzatore alla fine: dire quali file sono dovuti a quel controllo non costa poco.
- L'esito "fallito" si chiama `Incomplete`: è anche il caso in cui una parte del PC non si è potuta elencare.

## Protocollo e servizio

- [x] Numero e autore del controllo, rifiuto a chi non è l'autore né un amministratore
- [x] Intervallo minimo per utente e risposta con il tempo che manca
- [x] Messaggio di fine con esito e conteggi, `LastCheck`, versione del protocollo 7

## Chi chiama il servizio

- [x] Il canale passa l'utente del token; il servizio dice quando un controllo è troncato dal proprio arresto
- [x] `tripwarden check` segue il numero del controllo e scrive come è finito
