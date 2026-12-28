#![cfg(windows)]

#[path = "../../tripwarden-scan/tests/support/planted.rs"]
mod planted;

#[test]
fn libraries_planted_beside_the_program_are_not_loaded() {
    let (code, said) =
        planted::run_among_planted_libraries(env!("CARGO_BIN_EXE_tripwarden"), &["--help"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("Usage:"), "{said}");
}
