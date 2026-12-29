//! File digest, signature, static facts, and analysis types.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::event::WinPath;
use crate::finding::Weight;

/// A 32-byte SHA-256 digest, serialized as 64 lowercase hex characters in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256(pub [u8; 32]);

/// Error returned when a [`Sha256`] hex string has the wrong length or non-hex characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha256ParseError;

impl fmt::Display for Sha256ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected 64 hexadecimal characters for SHA-256")
    }
}

impl std::error::Error for Sha256ParseError {}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, &byte) in self.0.iter().enumerate() {
            buf[i * 2] = HEX[(byte >> 4) as usize];
            buf[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        f.write_str(std::str::from_utf8(&buf).unwrap_or_default())
    }
}

impl FromStr for Sha256 {
    type Err = Sha256ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return Err(Sha256ParseError);
        }
        let mut out = [0u8; 32];
        for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
            let hi = hex_nibble(pair[0]).ok_or(Sha256ParseError)?;
            let lo = hex_nibble(pair[1]).ok_or(Sha256ParseError)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// Authenticode or catalog signature verdict for a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    Microsoft,
    Trusted { signer: String },
    Invalid,
    Unsigned,
}

/// Why a file that is there was not examined, so that its signature and fingerprint are unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unexamined {
    /// Longer than the collector reads.
    TooLarge,
    /// Another program kept it open in a way that forbids reading it.
    Held,
    /// Reading it failed for another reason.
    Unreadable,
}

/// Static facts gathered for a file; any `None` field means unknown (e.g. unreadable or vanished).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileFacts {
    /// The path the file was seen by: in an event, or in what starts it.
    pub path: WinPath,
    /// Where the file is, when it is not at `path`: a folder on the way is a link to another.
    /// `None` also when that is not known. Read it with [`on_disk`](Self::on_disk). In a box,
    /// because few files have one and the rules remember tens of thousands of files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_path: Option<Box<WinPath>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_internet: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// Set only for a file that exists and was not read. A file that is gone has every other
    /// field unknown and nothing here.
    ///
    /// With both a content and a signature, which only the facts shown by a finding have, those
    /// were read before and the file cannot be read now, or was not found while its program runs
    /// and may put it back: see
    /// [`unreadable_now`](Self::unreadable_now). With a content alone the signature could not be
    /// told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexamined: Option<Unexamined>,
}

impl FileFacts {
    /// Where the file is, as far as is known. Whatever is done to the file is done there: a link
    /// may lead elsewhere by then.
    pub fn on_disk(&self) -> &WinPath {
        self.real_path.as_deref().unwrap_or(&self.path)
    }

    /// Why the file cannot be read now, when its content and signature are what was read of it
    /// before: a finding goes by that, and has to say so.
    pub fn unreadable_now(&self) -> Option<Unexamined> {
        self.unexamined
            .filter(|_| self.sha256.is_some() && self.signature.is_some())
    }
}

/// Origin of a known-malware match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MalwareSource {
    Defender,
    HashList,
}

/// Known-malware identification; `name` is `None` if the source reported no family name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KnownMalware {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub source: MalwareSource,
}

/// One YARA rule hit from file analysis (weight at most `Weight::Medium`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule: String,
    pub weight: Weight,
    /// Who wrote the rule, as many rule licences ask to be told; `None` when it does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

/// Result of running the sandboxed analyzer; `NotAnalyzed` is never treated as clean.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnalysisOutcome {
    Completed {
        #[serde(default)]
        yara: Vec<YaraMatch>,
    },
    NotAnalyzed {
        reason: String,
    },
}

/// Deeper analysis outcome for a file. `sha256` is `None` when the file could not be read whole;
/// `known` is `None` when not matched as known malware.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub path: WinPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256>,
    pub outcome: AnalysisOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<KnownMalware>,
}

/// Known-malware hash lookup; returns `None` when `hash` is not present.
pub trait HashLookup {
    fn lookup(&self, hash: &Sha256) -> Option<KnownMalware>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_round_trips_as_hex_and_rejects_bad_lengths() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let digest: Sha256 = serde_json::from_str(&format!("\"{hex}\"")).unwrap();
        assert_eq!(
            serde_json::to_string(&digest).unwrap(),
            format!("\"{hex}\"")
        );
        assert_eq!(hex.to_ascii_uppercase().parse::<Sha256>().unwrap(), digest);
        assert!(serde_json::from_str::<Sha256>("\"abcd\"").is_err());
        assert!(serde_json::from_str::<Sha256>(&format!("\"{hex}00\"")).is_err());
        assert!(serde_json::from_str::<Sha256>(&format!("\"{}\"", "g".repeat(64))).is_err());
    }

    #[test]
    fn why_a_file_was_not_examined_is_optional_and_old_data_still_reads() {
        let old = r#"{"path":{"text":"C:\\a.exe"}}"#;
        let facts: FileFacts = serde_json::from_str(old).unwrap();
        assert_eq!(facts.unexamined, None);
        assert_eq!(serde_json::to_string(&facts).unwrap(), old);
        for (reason, text) in [
            (Unexamined::TooLarge, "too_large"),
            (Unexamined::Held, "held"),
            (Unexamined::Unreadable, "unreadable"),
        ] {
            let facts = FileFacts {
                unexamined: Some(reason),
                ..facts.clone()
            };
            let json = serde_json::to_string(&facts).unwrap();
            assert!(
                json.ends_with(&format!(r#""unexamined":"{text}"}}"#)),
                "{json}"
            );
            assert_eq!(serde_json::from_str::<FileFacts>(&json).unwrap(), facts);
        }
    }

    #[test]
    fn a_real_path_is_optional_and_absent_from_what_was_saved_before() {
        let old = r#"{"path":{"text":"C:\\l\\a.exe"},"hidden":true}"#;
        let mut facts: FileFacts = serde_json::from_str(old).unwrap();
        assert_eq!((&facts.real_path, facts.on_disk()), (&None, &facts.path));
        assert_eq!(serde_json::to_string(&facts).unwrap(), old);
        facts.real_path = Some(Box::new(WinPath::new(r"D:\s\a.exe")));
        assert_eq!(facts.on_disk().text, r"D:\s\a.exe");
        let new = serde_json::to_string(&facts).unwrap();
        assert_eq!(serde_json::from_str::<FileFacts>(&new).unwrap(), facts);
    }
}
