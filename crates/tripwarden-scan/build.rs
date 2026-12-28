//! How the program is linked on Windows.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target = |name| std::env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_ENV") != "msvc" {
        return;
    }
    // The libraries the program imports are taken from System32 only: one planted beside the
    // program, as in a Downloads folder, is not loaded. A link argument given here is not
    // replaced by `RUSTFLAGS`.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    // A release must need nothing but Windows. `.cargo/config.toml` asks for it, and a
    // `RUSTFLAGS` variable silently replaces what is there: then no release is built.
    let features = target("CARGO_CFG_TARGET_FEATURE");
    assert!(
        target("PROFILE") != "release" || features.split(',').any(|name| name == "crt-static"),
        "a release needs the C runtime linked in: unset RUSTFLAGS, or add \
         `-C target-feature=+crt-static` to it"
    );
}
