//! What is inside the programs of this crate besides their code: the manifest, the icon and the
//! version.
use embed_manifest::{
    manifest::{ActiveCodePage, DpiAwareness, ExecutionLevel, SupportedOS},
    new_manifest,
};
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    for file in ["build.rs", "resources.rc", "assets/tripwarden.ico"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let target = |name| env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_ENV") != "msvc" {
        return Ok(());
    }
    // As in the other programs: a release needs nothing but Windows.
    let features = target("CARGO_CFG_TARGET_FEATURE");
    if target("PROFILE") == "release" && !features.split(',').any(|name| name == "crt-static") {
        return Err(
            "a release needs the C runtime linked in: unset RUSTFLAGS, or add \
                    `-C target-feature=+crt-static` to it"
                .into(),
        );
    }

    // Common Controls 6 are in every manifest of this builder.
    let manifest = new_manifest("Franz-89.Tripwarden")
        .dpi_awareness(DpiAwareness::PerMonitorV2)
        .active_code_page(ActiveCodePage::Utf8)
        .requested_execution_level(ExecutionLevel::AsInvoker)
        .supported_os(SupportedOS::Windows10..=SupportedOS::Windows10);
    let path = PathBuf::from(env::var("OUT_DIR")?).join("tripwarden-ui.manifest");
    fs::write(&path, manifest.to_string())?;
    // `embed_manifest` itself links it into binaries only, not into the examples.
    for argument in [
        "/MANIFEST:EMBED".into(),
        format!("/MANIFESTINPUT:{}", path.display()),
        "/MANIFESTUAC:NO".into(),
    ] {
        println!("cargo:rustc-link-arg-bins={argument}");
        println!("cargo:rustc-link-arg-examples={argument}");
    }
    // Libraries come from System32 only. DirectWrite is loaded when the window first draws, and
    // UI Automation when a screen reader first asks: the icon lives without them.
    for argument in [
        "/DEPENDENTLOADFLAG:0x800",
        "/DELAYLOAD:dwrite.dll",
        "/DELAYLOAD:uiautomationcore.dll",
        "/DELAYLOAD:oleaut32.dll",
        "delayimp.lib",
    ] {
        println!("cargo:rustc-link-arg-bins={argument}");
    }

    let text = env::var("CARGO_PKG_VERSION")?;
    let numbers = text.split(['.', '-', '+']).take(3);
    let numbers: Vec<_> = numbers.chain(["0"]).collect();
    let version = [
        format!("VERSION_COMMA={}", numbers.join(",")),
        format!("VERSION_TEXT=\"{text}\""),
    ];
    embed_resource::compile("resources.rc", &version).manifest_required()?;
    embed_resource::compile_for_examples("resources.rc", &version).manifest_required()?;
    Ok(())
}
