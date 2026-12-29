//! Digests that stand for what was read, to know it again without keeping it.

use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::LazyLock;

/// Whoever writes a malicious program chooses its texts, and with a key that everybody knows two
/// of them with the same digest take minutes to find: one would be told and the other not. So the
/// key is drawn once for each process and told to nobody.
static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Stands for `what` until the process ends: never save it, another run gives another.
pub(crate) fn digest(what: &(impl Hash + ?Sized)) -> u64 {
    KEY.hash_one(what)
}
