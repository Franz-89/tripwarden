//! Digests that stand for texts in memory, to compare them without keeping them.

use std::hash::{BuildHasher, DefaultHasher, Hash, RandomState};
use std::sync::LazyLock;

/// Whoever writes a malicious program chooses its texts, and with a key that everybody knows two
/// of them with the same digest take minutes to find: one would be read and the other accepted.
/// So the key is drawn once for each process and told to nobody.
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Stands for `what` until the service ends. Never save it, and make nothing depend on its value
/// or on the order of two of them: both are others at the next start.
pub(crate) fn digest(what: &(impl Hash + ?Sized)) -> u64 {
    KEY.hash_one(what)
}

/// For what is given a piece at a time. Its result is as good as a [`digest`], for as long.
pub(crate) fn hasher() -> DefaultHasher {
    KEY.build_hasher()
}

#[cfg(test)]
mod tests {
    use std::hash::Hasher;

    use super::*;

    #[test]
    fn a_digest_has_a_key_of_its_own_and_is_the_same_everywhere_in_the_process() {
        let text = "powershell -w hidden";
        let mut plain = DefaultHasher::new();
        text.hash(&mut plain);
        assert_ne!(digest(text), plain.finish());
        // Another process, or another key, would give another.
        assert_ne!(digest(text), RandomState::new().hash_one(text));

        let elsewhere = std::thread::spawn(move || digest(text)).join().unwrap();
        assert_eq!(digest(text), elsewhere);
        let mut pieces = hasher();
        text.hash(&mut pieces);
        assert_eq!(digest(text), pieces.finish());
        assert_ne!(digest(text), digest("powershell -w hidde"));
    }
}
