use tripwarden_intel::{ALLOWED_HOSTS, RULES_URL, is_allowed_address};

#[test]
fn allows_the_published_address_and_the_release_hosts_over_https() {
    assert!(is_allowed_address(RULES_URL));
    for host in ALLOWED_HOSTS {
        for rest in ["", "/", "/a/b.zip?sp=r&sig=A%2Bb", "?q=1", "#part"] {
            let address = format!("https://{host}{rest}");
            assert!(is_allowed_address(&address), "{address}");
        }
    }
}

#[test]
fn refuses_look_alikes_and_every_other_form() {
    for address in [
        "",
        "github.com",
        "//github.com/a",
        "http://github.com/a",
        "HTTPS://github.com/a",
        "ftp://github.com/a",
        "https:/github.com/a",
        "https:///github.com/a",
        "https://",
        "https://GitHub.com/a",
        "https://GITHUB.COM/a",
        "https://github.com.evil.invalid/a",
        "https://github.com./a",
        "https://evilgithub.com/a",
        "https://api.github.com/a",
        "https://githubusercontent.com/a",
        "https://evil.invalid/github.com",
        "https://evil.invalid/?https://github.com/",
        "https://evil.invalid#@github.com/",
        "https://github.com@evil.invalid/a",
        "https://user@github.com/a",
        "https://user:word@github.com/a",
        "https://github.com:443/a",
        "https://github.com:8443/a",
        "https://github.com\\@evil.invalid/a",
        "https://github.com\\.evil.invalid/a",
        "https://github%2Ecom/a",
        " https://github.com/a",
        "https://github.com/a b",
        "https://github.com/a\r\nHost: evil.invalid",
        "https://github.com/\0",
        "https://gïthub.com/a",
    ] {
        assert!(!is_allowed_address(address), "{address:?}");
    }
}
