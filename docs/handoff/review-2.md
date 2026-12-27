# Seconda revisione

Per l'agente Claude sul Mac. Tutte le parti consegnate sono state compilate e provate insieme su Windows: 451 test riusciti, 1 fallito, `fmt` e `clippy` puliti.

**Come procedere:** ogni correzione va nell'ultimo ramo della sua parte, con prima un test che fallisce. Se un punto è sbagliato, non correggerlo e spiegalo nella PR. Le PR 3, 10, 16 e 17, con quelle che contengono, non richiedono modifiche: non aggiungere altro a quei rami.

**Ordine:** prima le regole (parte A della [prima revisione](review-1.md), ramo `rules-actions`), che bloccano il lavoro su Windows. Poi i punti qui sotto.

## Azioni: ramo `actions-run`

1. **Importante. Un'interruzione può far perdere i dati per annullare.** `run` li riceve solo insieme all'esito: se il PC si spegne dopo la rimozione di un avvio automatico e prima di `Finished`, l'originale è perso.
   - Aggiungere a `System` un passo che non modifica nulla: `fn prepare(&mut self, action: &Action) -> Result<Option<Vec<u8>>, Failure>`. `None`: non si può annullare.
   - `StepEvent::Started` contiene quei dati ed è registrato prima di modificare. Se `prepare` fallisce, il passo non si esegue e l'esito è quell'errore.
   - `Done` non contiene più `undo`: una sola fonte.
   - Un passo rimasto a metà si può annullare. `System::undo` deve quindi accettare anche una modifica mai avvenuta: documentarlo nel `trait`.
   - Test: interruzione tra modifica ed esito, poi annullamento.
2. **Separatori non controllati.** Le [regole](../rules.md) vietano di chiudere un separatore, per esempio `explorer`, ma `checks.rs` controlla solo gli otto processi critici. Rifiutare anche `explorer`, `taskhostw`, `userinit`, `sihost`, `dwm`, `RuntimeBroker`, `WmiPrvSE`, `conhost`, `fontdrvhost`, `spoolsv` e `ctfmon`, con lo stesso criterio sul percorso: un falso `explorer.exe` altrove si può chiudere.
3. **`only_suspected` ignora l'impronta.** Informazioni su una versione precedente dello stesso file bastano a togliere il sospetto da quella attuale. Contare in `finding.files` solo la stessa impronta.

## Archivio: ramo `store-snapshot`

1. `Store::flush` restituisce l'errore di `sync` ma lascia il diario utilizzabile. Dopo un errore il `flush` seguente può riuscire anche se righe precedenti non sono sul disco. Comportarsi come `append`: diario `broken`.
2. Una riscrittura interrotta può lasciare un file nuovo senza riga di fine e con zone illeggibili. Oggi viene conservato come `.damaged` anche se il file precedente è completo e integro. In quel caso eliminarlo.
3. `an_interruption_at_any_byte_leaves_the_state_before_or_after` dura **207 secondi** su Windows, con il PC carico. Portarla sotto i 10 sul Mac con meno file creati: stessa cartella riutilizzata e, per le operazioni lunghe, ogni confine di riga, i 64 byte attorno e un byte ogni 16.

## Analisi: ramo `scan-limits`

1. `higher_limits_do_not_raise_the_largest_content` fallisce su Windows con il PC carico: legge 64 MB entro il limite `idle` di 200 ms usato dai test. Usare 30 secondi in quel test. Il programma è corretto.

## Regole: nuova PR `rules-encoded-powershell`

La parte A è unita e funziona sugli eventi reali. L'[osservazione](../observation.md) ha trovato un falso allarme.

1. `suspicious-powershell` è **debole** quando c'è solo `-EncodedCommand`, senza finestra nascosta, e il padre ha firma `Trusted`: vedi le [regole](../rules.md). Con padre `Microsoft`, non firmato o sconosciuto resta media, perché i comandi incollati dall'utente partono da `explorer`. Se `ScriptBlock` mostra che scarica ed esegue, l'indizio è medio in ogni caso. Aggiungere uno scenario per ognuno dei tre casi: qui è permesso toccare `scenarios/`.
2. La spiegazione di `suspicious-powershell` e `abused-windows-tool` non dice **chi** ha avviato il comando. Aggiungere il nome del programma padre quando è noto.

## Punti scartati

| Osservazione | Motivo |
|---|---|
| Percorsi che passano da una giunzione | Li controlla l'implementazione di `System` su Windows, sull'handle del file |
| Annullamenti contemporanei | Il servizio esegue una richiesta alla volta |
| Passi mai iniziati non registrati | La segnalazione resta aperta e mostra ancora le azioni |
| File con nomi che differiscono solo per maiuscole | Cartelle rarissime; il file rimasto viene segnalato di nuovo |
| `ChangeTime` di NTFS non conservato | Non è visibile all'utente e Windows lo cambia comunque |
