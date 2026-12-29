//! The manifest of the programs that open the window.
use embed_manifest::{
    manifest::{ActiveCodePage, DpiAwareness, ExecutionLevel, SupportedOS},
    new_manifest,
};
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return Ok(());
    }
    // Common Controls 6 are in every manifest of this builder.
    let manifest = new_manifest("Franz-89.Tripwarden")
        .dpi_awareness(DpiAwareness::PerMonitorV2)
        .active_code_page(ActiveCodePage::Utf8)
        .requested_execution_level(ExecutionLevel::AsInvoker)
        .supported_os(SupportedOS::Windows10..=SupportedOS::Windows10);
    let path = PathBuf::from(env::var("OUT_DIR")?).join("tripwarden-ui.manifest");
    fs::write(&path, manifest.to_string())?;
    // `embed_manifest` itself links it into binaries only, and there are none yet: Cargo refuses
    // that. The day there is one, `-bins` needs the same three arguments.
    for argument in [
        "/MANIFEST:EMBED".into(),
        format!("/MANIFESTINPUT:{}", path.display()),
        "/MANIFESTUAC:NO".into(),
    ] {
        println!("cargo:rustc-link-arg-examples={argument}");
    }
    Ok(())
}
