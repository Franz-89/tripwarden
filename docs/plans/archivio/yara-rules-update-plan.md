# Aggiornamento delle regole YARA

Il pacchetto `core` di YARA Forge viene scaricato e compilato al massimo una volta al giorno, in `tripwarden-intel`. Rete e compilatore sono tratti realizzati su Windows.

## Decisioni

- Punto di conferma: un file compilato con un nuovo nome datato e un manifesto sostituito in un colpo solo, unica fonte su quale file vale.
- Il tentativo si registra prima dello scaricamento; un orologio spostato indietro fa ripartire l'attesa di un giorno dall'ora nuova.
- Un compilatore di versione diversa ottiene un tentativo immediato, uno solo.
- Il testo delle regole resta in memoria; anche lo zip resta in memoria.
- Gli errori di `Fetch` e `Compile` non contengono testo: i messaggi del compilatore citano le regole.
- Il file sostituito si cancella al tentativo successivo, perché può essere ancora in lettura.

## Passo unico

- [x] Indirizzi ammessi (`ALLOWED_HOSTS`)
- [x] Lettura dello zip in memoria, con limiti e rifiuto dei duplicati
- [x] Manifesto, verifica delle regole correnti e pulizia dei residui
- [x] Aggiornamento giornaliero, interruzioni e rifiuti
- [x] Prova sul pacchetto reale
