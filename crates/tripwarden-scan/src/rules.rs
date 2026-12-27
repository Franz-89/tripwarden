//! Rule compilation, and the file format of compiled rules.
//!
//! Rules quote the malware they look for, so an antivirus takes a file that holds them for that
//! malware. The payload is therefore encrypted, with its own digest in the header as the key:
//! that makes it inert, and is neither a secret nor a protection against changes.

use std::fmt;
use std::io::{self, Write};
use std::panic::catch_unwind;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

/// Most messages kept for rejected rules.
const MAX_REJECTED: usize = 100;
/// Longest message kept for a rejected rule, in characters.
const MAX_REJECTED_CHARS: usize = 500;

const MAGIC: &[u8; 8] = b"TWRULES\0";
const FORMAT_VERSION: u32 = 2;

/// Compiled rules, ready for analysis.
pub struct Rules(pub(crate) yara_x::Rules);

/// Outcome of [`compile`].
pub struct Compiled {
    pub rules: Rules,
    /// Messages for the first 100 errors, each at most 500 characters.
    pub rejected: Vec<String>,
    /// All errors, including those without a message in `rejected`.
    pub rejected_count: usize,
}

/// Why [`Rules::load`] refused its input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The input is not a compiled rules file.
    NotRules,
    /// The file uses another version of the format.
    UnsupportedVersion(u32),
    /// The file is truncated or altered.
    Corrupt,
    /// The rules engine refuses the content, typically because it comes from another version.
    Incompatible(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRules => f.write_str("not a compiled rules file"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported rules format version {version}")
            }
            Self::Corrupt => f.write_str("the compiled rules file is damaged"),
            Self::Incompatible(reason) => write!(f, "incompatible compiled rules: {reason}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// Encrypts or decrypts a payload with its digest. The nonce is fixed because another payload has
/// another key.
fn apply_cipher(digest: [u8; 32], payload: &mut [u8]) {
    ChaCha20::new(&digest.into(), &[0; 12].into()).apply_keystream(payload);
}

/// Compiles rule texts. A rule that does not compile is left out and reported; the others are
/// kept. An unterminated string also loses whatever follows it in the same text.
///
/// `include` statements are refused, so rule text cannot make the compiler read files.
pub fn compile<'a>(sources: impl IntoIterator<Item = &'a str>) -> Compiled {
    let mut compiler = yara_x::Compiler::new();
    compiler.enable_includes(false).switch_all_warnings(false);
    for source in sources {
        // The result only repeats the first of the errors collected below.
        let _ = compiler.add_source(source);
    }
    let errors = compiler.errors();
    let rejected_count = errors.len();
    let rejected = errors
        .iter()
        .take(MAX_REJECTED)
        .map(|error| error.to_string().chars().take(MAX_REJECTED_CHARS).collect())
        .collect();
    Compiled {
        rules: Rules(compiler.build()),
        rejected,
        rejected_count,
    }
}

impl Rules {
    pub fn len(&self) -> usize {
        self.0.iter().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Writes the compiled rules, preceded by a header that lets [`Rules::load`] detect damage.
    pub fn save(&self, writer: &mut impl Write) -> io::Result<()> {
        let mut payload = self.0.serialize().map_err(io::Error::other)?;
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        apply_cipher(digest, &mut payload);
        writer.write_all(MAGIC)?;
        writer.write_all(&FORMAT_VERSION.to_le_bytes())?;
        writer.write_all(&digest)?;
        writer.write_all(&payload)?;
        writer.flush()
    }

    /// Reads what [`Rules::save`] wrote.
    ///
    /// The digest in the header detects accidental damage, not a deliberate replacement: only a
    /// trusted program may be able to write the file.
    pub fn load(bytes: &[u8]) -> Result<Self, LoadError> {
        let after_magic = bytes.strip_prefix(MAGIC).ok_or(LoadError::NotRules)?;
        let (version, after_version) = after_magic
            .split_first_chunk::<4>()
            .ok_or(LoadError::Corrupt)?;
        let version = u32::from_le_bytes(*version);
        if version != FORMAT_VERSION {
            return Err(LoadError::UnsupportedVersion(version));
        }
        let (digest, payload) = after_version
            .split_first_chunk::<32>()
            .ok_or(LoadError::Corrupt)?;
        let mut payload = payload.to_vec();
        apply_cipher(*digest, &mut payload);
        // Checked first: the engine is not safe against altered input.
        if Sha256::digest(&payload).as_slice() != digest.as_slice() {
            return Err(LoadError::Corrupt);
        }
        match catch_unwind(|| yara_x::Rules::deserialize(&payload)) {
            Ok(Ok(rules)) => Ok(Self(rules)),
            Ok(Err(error)) => Err(LoadError::Incompatible(error.to_string())),
            Err(_) => Err(LoadError::Incompatible(
                "the rules engine failed while reading them".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::event::WinPath;
    use tripwarden_core::file::AnalysisOutcome;

    use super::*;
    use crate::analyze;

    const VERSION_END: usize = MAGIC.len() + 4;
    const HEADER_LEN: usize = VERSION_END + 32;

    fn names(rules: &Rules) -> Vec<&str> {
        rules.0.iter().map(|rule| rule.identifier()).collect()
    }

    #[test]
    fn invalid_rule_is_dropped_and_neighbours_still_match() {
        let compiled = compile([
            r#"rule first { condition: true }
               rule bad_condition { condition: nope }
               rule bad_hex { strings: $a = { ZZ } condition: $a }
               rule last { condition: true }"#,
            "rule other_source { condition: true }",
        ]);
        assert_eq!(names(&compiled.rules), ["first", "last", "other_source"]);
        assert_eq!(compiled.rules.len(), 3);
        assert_eq!(compiled.rejected_count, 2);
        assert_eq!(compiled.rejected.len(), 2);

        let analysis = analyze(&compiled.rules, WinPath::new("a"), b"x");
        let AnalysisOutcome::Completed { yara } = analysis.outcome else {
            panic!("not completed");
        };
        assert_eq!(yara.len(), 3);
    }

    #[test]
    fn unterminated_string_is_reported_and_only_affects_its_own_text() {
        let compiled = compile([
            "rule first { condition: true }\n\
             rule open { strings: $a = \"x condition: $a }\n\
             rule lost { condition: true }",
            "rule other_source { condition: true }",
        ]);
        assert!(compiled.rejected_count > 0);
        assert!(names(&compiled.rules).contains(&"other_source"));
        assert!(!names(&compiled.rules).contains(&"open"));
    }

    #[test]
    fn unknown_module_is_reported() {
        let compiled = compile(["import \"nomodule\"\nrule first { condition: true }"]);
        assert_eq!(compiled.rejected_count, 1);
        assert!(compiled.rejected[0].contains("nomodule"));
        assert_eq!(names(&compiled.rules), ["first"]);
    }

    #[test]
    fn include_is_refused() {
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let source = format!("include \"{file}\"\nrule first {{ condition: true }}");
        let compiled = compile([source.as_str()]);
        assert_eq!(compiled.rejected_count, 1);
        assert!(!compiled.rejected[0].contains("[package]"));
        assert_eq!(names(&compiled.rules), ["first"]);
    }

    #[test]
    fn rejected_messages_are_bounded() {
        let long_name = "x".repeat(100);
        let source: String = (0..150)
            .map(|i| {
                format!(
                    "rule r{i} {{ condition: {long_name}{}é }}\n",
                    "è".repeat(600)
                )
            })
            .chain((0..150).map(|i| format!("rule s{i} {{ condition: {long_name} }}\n")))
            .collect();
        let compiled = compile([source.as_str()]);
        assert!(compiled.rejected_count >= 150);
        assert_eq!(compiled.rejected.len(), MAX_REJECTED);
        assert!(
            compiled
                .rejected
                .iter()
                .all(|message| message.chars().count() <= MAX_REJECTED_CHARS)
        );
    }

    fn saved() -> (Rules, Vec<u8>) {
        let rules = compile([
            r#"rule heavy { meta: score = 80 strings: $a = "inert.invalid" condition: $a }
               rule light { condition: filesize > 0 }"#,
        ])
        .rules;
        let mut bytes = Vec::new();
        rules.save(&mut bytes).unwrap();
        (rules, bytes)
    }

    #[test]
    fn saved_rules_give_the_same_matches() {
        let (rules, bytes) = saved();
        let loaded = Rules::load(&bytes).unwrap();
        assert_eq!(loaded.len(), 2);
        let content = b"see inert.invalid";
        assert_eq!(
            analyze(&loaded, WinPath::new("a"), content),
            analyze(&rules, WinPath::new("a"), content)
        );
    }

    #[test]
    fn saved_rules_hold_no_text_of_the_rules() {
        let (rules, bytes) = saved();
        let holds = |bytes: &[u8], text: &str| {
            bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        for text in ["inert.invalid", "heavy", "light"] {
            assert!(holds(&rules.0.serialize().unwrap(), text), "{text}");
            assert!(!holds(&bytes, text), "{text}");
        }
    }

    #[test]
    fn damaged_files_are_refused() {
        let (_, bytes) = saved();
        let refusal = |bytes: &[u8]| Rules::load(bytes).err();

        assert_eq!(refusal(b""), Some(LoadError::NotRules));
        assert_eq!(
            refusal(b"rule a { condition: true }"),
            Some(LoadError::NotRules)
        );
        for end in [
            4,
            MAGIC.len(),
            VERSION_END,
            HEADER_LEN - 1,
            HEADER_LEN,
            bytes.len() - 1,
        ] {
            let expected = if end < MAGIC.len() {
                LoadError::NotRules
            } else {
                LoadError::Corrupt
            };
            assert_eq!(refusal(&bytes[..end]), Some(expected), "cut at {end}");
        }

        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(refusal(&longer), Some(LoadError::Corrupt));

        // Every header byte, and bytes spread over the whole payload.
        let step = (bytes.len() / 200).max(1);
        for at in (0..HEADER_LEN)
            .chain((HEADER_LEN..bytes.len()).step_by(step))
            .chain([bytes.len() - 1])
        {
            let mut damaged = bytes.clone();
            damaged[at] ^= 0x40;
            let expected = if at < MAGIC.len() {
                matches!(refusal(&damaged), Some(LoadError::NotRules))
            } else if at < VERSION_END {
                matches!(refusal(&damaged), Some(LoadError::UnsupportedVersion(_)))
            } else {
                matches!(refusal(&damaged), Some(LoadError::Corrupt))
            };
            assert!(expected, "byte {at}");
        }
    }

    #[test]
    fn other_format_version_and_foreign_payload_are_refused() {
        let (_, mut bytes) = saved();
        bytes[MAGIC.len()..VERSION_END].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            Rules::load(&bytes).err(),
            Some(LoadError::UnsupportedVersion(7))
        );

        // A sound header around content that the engine does not understand.
        let mut payload = *b"not engine data";
        let digest: [u8; 32] = Sha256::digest(payload).into();
        apply_cipher(digest, &mut payload);
        let mut foreign = [MAGIC.as_slice(), &FORMAT_VERSION.to_le_bytes()].concat();
        foreign.extend_from_slice(&digest);
        foreign.extend_from_slice(&payload);
        assert!(matches!(
            Rules::load(&foreign),
            Err(LoadError::Incompatible(_))
        ));
    }
}
