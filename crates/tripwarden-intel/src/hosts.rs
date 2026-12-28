//! Where a download of the rules may go.

/// The publisher's address and the two hosts its release files are redirected to.
pub const ALLOWED_HOSTS: [&str; 3] = [
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// Whether `url` is an HTTPS address of exactly one of [`ALLOWED_HOSTS`].
///
/// Only the plain form is accepted: no user, no port, no upper case in scheme or host, and only
/// printable ASCII, so that no HTTP client can read another host into the same text.
///
/// ```
/// use tripwarden_intel::is_allowed_address;
///
/// assert!(is_allowed_address("https://github.com/a.zip"));
/// assert!(!is_allowed_address("https://github.com.evil.invalid/a.zip"));
/// ```
pub fn is_allowed_address(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    url.bytes().all(|byte| byte.is_ascii_graphic()) && ALLOWED_HOSTS.contains(&host)
}
