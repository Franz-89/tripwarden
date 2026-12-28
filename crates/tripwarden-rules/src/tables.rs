//! Rule weights and name lists. Data only; every entry is matched ignoring case, and program
//! names are written without the `.exe` suffix.

use tripwarden_core::{RuleId, Weight};

pub(crate) const RULES: &[(RuleId, Weight)] = &[
    (RuleId::DefenderWeakened, Weight::Strong),
    (RuleId::DefenderNarrowExclusion, Weight::Weak),
    (RuleId::KnownMalware, Weight::Strong),
    (RuleId::SystemNameImitation, Weight::Strong),
    (RuleId::DocumentSpawnsInterpreter, Weight::Strong),
    (RuleId::AutostartHiddenInterpreter, Weight::Strong),
    (RuleId::AbusedWindowsTool, Weight::Medium),
    (RuleId::AutostartUnsigned, Weight::Medium),
    (RuleId::SuspiciousPowershell, Weight::Medium),
    (RuleId::YaraMatch, Weight::Medium),
    (RuleId::UnsignedUnusualFolder, Weight::Weak),
    (RuleId::RecurringDetection, Weight::Strong),
    (RuleId::UnexaminedProgram, Weight::Weak),
    (RuleId::OutsideExtension, Weight::Medium),
    (RuleId::UnsignedProxy, Weight::Medium),
    (RuleId::HostsRedirect, Weight::Medium),
    (RuleId::BrowserShortcut, Weight::Medium),
    (RuleId::UnreadHosts, Weight::Weak),
    (RuleId::UnreadFolder, Weight::Medium),
];

/// Host of each browser's store of extensions, and how the path of its update address starts.
pub(crate) const CHROME_STORE: (&str, &str) = ("clients2.google.com", "/service/update2/crx");
pub(crate) const EDGE_STORE: (&str, &str) = ("edge.microsoft.com", "/extensionwebstorebase/v1/crx");
pub(crate) const ADDONS_STORE: (&str, &str) = ("addons.mozilla.org", "/");

/// Browsers whose shortcuts are read.
pub(crate) const BROWSERS: &[&str] = &[
    "chrome",
    "chrome_proxy",
    "chromium",
    "msedge",
    "msedge_proxy",
    "firefox",
    "brave",
    "opera",
    "vivaldi",
    "iexplore",
];

/// Options of a browser that take its defences away, send its traffic elsewhere, let another
/// program drive it or run a program inside it. Profiles and app mode are ordinary.
pub(crate) const DANGEROUS_OPTIONS: &[&str] = &[
    "load-extension",
    "disable-extensions-except",
    "disable-web-security",
    // Secure pages then take code sent in the clear.
    "allow-running-insecure-content",
    // Writes down the keys of every connection.
    "ssl-key-log-file",
    "ignore-certificate-errors",
    "no-sandbox",
    "proxy-server",
    "proxy-pac-url",
    "host-resolver-rules",
    "host-rules",
    "remote-debugging-port",
    "remote-debugging-pipe",
    "remote-debugging-address",
    "start-debugger-server",
    "browser-subprocess-path",
    "renderer-cmd-prefix",
    "utility-cmd-prefix",
    "gpu-launcher",
];

/// An option of Firefox only, that lets another program drive it.
pub(crate) const FIREFOX_OPTION: &str = "marionette";

/// Endings of file names that a name of a site is not mistaken for.
pub(crate) const PAGE_ENDINGS: &[&str] = &[
    "htm", "html", "xhtml", "mht", "mhtml", "shtml", "pdf", "svg", "xml", "txt", "json", "jpg",
    "jpeg", "png", "gif", "webp", "bmp", "ico", "mp3", "mp4", "webm", "url", "lnk", "js", "css",
];

// Sites a line of the `hosts` file is judged by: the name itself and every name under it. Few and
// certain rather than many; none of these lists is complete.
pub(crate) const SECURITY_SITES: &[&str] = &[
    "kaspersky.com",
    "bitdefender.com",
    "eset.com",
    "avast.com",
    "avg.com",
    "avira.com",
    "malwarebytes.com",
    "mcafee.com",
    "norton.com",
    "sophos.com",
    "trendmicro.com",
    "f-secure.com",
    "virustotal.com",
    "wdcp.microsoft.com",
    "wd.microsoft.com",
    "smartscreen.microsoft.com",
];

/// Where Windows, Defender and the browsers fetch their updates.
pub(crate) const UPDATE_SITES: &[&str] = &[
    "windowsupdate.com",
    "update.microsoft.com",
    "windowsupdate.microsoft.com",
    "download.microsoft.com",
    "definitionupdates.microsoft.com",
    "delivery.mp.microsoft.com",
    "update.googleapis.com",
    "aus5.mozilla.org",
];

/// Large banks of Italy and Spain, and international payment services.
pub(crate) const BANK_SITES: &[&str] = &[
    "intesasanpaolo.com",
    "unicredit.it",
    "bancobpm.it",
    "bper.it",
    "mps.it",
    "poste.it",
    "finecobank.com",
    "bancosantander.es",
    "santander.com",
    "bbva.es",
    "caixabank.es",
    "bancsabadell.com",
    "paypal.com",
    "wise.com",
    "revolut.com",
];

/// `suspicious-powershell` when encoding is all there is to say and the program that started
/// PowerShell has a trusted signature: development tools encode ordinary commands.
pub(crate) const ENCODED_FROM_TRUSTED: Weight = Weight::Weak;

/// Default weight of a rule; a rule missing from [`RULES`] counts as weak.
pub fn weight(rule: RuleId) -> Weight {
    RULES
        .iter()
        .find(|(id, _)| *id == rule)
        .map_or(Weight::Weak, |(_, weight)| *weight)
}

/// The names that Defender gives to the EICAR file, which does no harm: it is there to try whether
/// an antivirus works. In small letters, and compared whole: a threat could have one inside its
/// name.
pub(crate) const TEST_THREATS: &[&str] = &["eicar_test_file", "virus:dos/eicar_test_file"];

pub(crate) const INTERPRETERS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
];

/// Programs that start the program named in their arguments. `cmd` is one too, and already an
/// interpreter.
pub(crate) const LAUNCHERS: &[&str] = &["start", "conhost", "forfiles", "pcalua"];

/// Interpreters that open the address they are given.
pub(crate) const ADDRESS_INTERPRETERS: &[&str] = &["mshta", "wscript", "cscript"];

pub(crate) const DOCUMENT_PROGRAMS: &[&str] = &[
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "onenote",
    "msaccess",
    "mspub",
    "visio",
    "soffice.bin",
    "acrord32",
    "acrobat",
    "foxitpdfreader",
    "foxitreader",
    "sumatrapdf",
];

/// `MSBuild`, `csc`, `vbc` and `cvtres` are left out: ordinary builds run them.
pub(crate) const ABUSED_TOOLS: &[&str] = &[
    "addinprocess",
    "addinprocess32",
    "addinutil",
    "regasm",
    "regsvcs",
    "installutil",
    "aspnet_compiler",
    "jsc",
];

pub(crate) const WINDOWS_NAMES: &[&str] = &[
    "svchost",
    "lsass",
    "csrss",
    "smss",
    "wininit",
    "winlogon",
    "services",
    "explorer",
    "spoolsv",
    "taskhostw",
    "dwm",
    "conhost",
    "runtimebroker",
    "sihost",
    "ctfmon",
    "dllhost",
    "userinit",
    "fontdrvhost",
    "cmd",
    "powershell",
    "rundll32",
    "regsvr32",
    "mshta",
    "wscript",
    "cscript",
];

pub(crate) const SEPARATORS: &[&str] = &[
    "explorer",
    "services",
    "svchost",
    "taskhostw",
    "wininit",
    "winlogon",
    "userinit",
    "sihost",
    "runtimebroker",
    "wmiprvse",
    "windowsterminal",
    "openconsole",
    "conhost",
    "code",
    "devenv",
    "idea64",
    "phpstorm64",
    "webstorm64",
    "pycharm64",
    "rustrover64",
    "claude",
    "codex",
    "chatgpt",
    "agy",
];

/// Never proposed for termination when they run from the Windows folder.
pub(crate) const CRITICAL_PROCESSES: &[&str] = &[
    "system", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "svchost",
];

pub(crate) const SHELLS: &[&str] = &["cmd", "powershell", "pwsh", "bash"];

pub(crate) const POWERSHELLS: &[&str] = &["powershell", "pwsh"];

/// Extensions whose exclusion lets any program or script through.
pub(crate) const BROAD_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "hta", "msi", "lnk", "jar",
];

/// Download names, found anywhere in a text.
pub(crate) const DOWNLOAD_NAMES: &[&str] = &[
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "net.webclient",
];

/// Short download names, found only as whole words.
pub(crate) const DOWNLOAD_ALIASES: &[&str] = &["iwr", "irm"];

/// Execution names, found anywhere in a text.
pub(crate) const EXECUTE_NAMES: &[&str] = &[
    "invoke-expression",
    "start-process",
    "[scriptblock]::create",
    "assembly]::load",
];

/// Short execution names, found only as whole words.
pub(crate) const EXECUTE_ALIASES: &[&str] = &["iex"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_has_one_weight() {
        for (index, (rule, expected)) in RULES.iter().enumerate() {
            assert!(RULES[index + 1..].iter().all(|(other, _)| other != rule));
            assert_eq!(weight(*rule), *expected);
        }
        assert_eq!(RULES.len(), 19);
        assert_eq!(weight(RuleId::DefenderNarrowExclusion), Weight::Weak);
        assert_eq!(weight(RuleId::YaraMatch), Weight::Medium);
        assert_eq!(weight(RuleId::RecurringDetection), Weight::Strong);
    }
}
