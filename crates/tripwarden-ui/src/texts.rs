//! What the window without a service and the icon say. `tripwarden-view` will bring the sentences
//! of every state, in Italian and in English; until then there are only these.

pub(crate) const TOOLTIP_STOPPED: &str =
    "Tripwarden: il servizio è fermo, adesso non controlla niente";

pub(crate) const OPEN: &str = "&Apri Tripwarden";
pub(crate) const CHECK_NOW: &str = "&Controlla ora";
pub(crate) const SETTINGS: &str = "&Impostazioni";
pub(crate) const CLOSE_ICON: &str = "C&hiudi l'icona";
/// Under the last choice, so that nobody takes it for the end of the protection.
pub(crate) const PROTECTION_GOES_ON: &str = "La protezione continua anche senza icona";
pub(crate) const PROTECTION_IS_OFF: &str = "Il servizio è fermo: la protezione è già spenta";

pub(crate) const NO_WINDOW: (&str, &str) = (
    "La finestra non si è aperta",
    "Windows non ha avviato tripwarden-ui.exe. Riprova tra un momento.",
);

pub(crate) const LIST_LATER: &str = "L'elenco si vede quando il servizio riparte.";
pub(crate) const THEMES: [&str; 3] = ["Sistema", "Chiaro", "Scuro"];
pub(crate) const LANGUAGES: [&str; 2] = ["Italiano", "English"];
pub(crate) const THEME: (&str, &str) = ("Tema", "Sistema segue l'aspetto scelto in Windows.");
pub(crate) const LANGUAGE: (&str, &str) = (
    "Lingua",
    "Per la finestra e per gli avvisi. Per ora i testi sono solo in italiano.",
);
pub(crate) const PROTECTION: (&str, &str) = (
    "Protezione",
    "Le impostazioni della protezione si vedono quando il servizio riparte.",
);
