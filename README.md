# Tripwarden

A free, lightweight anti-malware sentinel for Windows. Instead of scanning every file you
open, it watches the few places malware almost always has to touch, connects the clues and
explains what happened in plain language. It works alongside Microsoft Defender and does not
replace it.

**Status: in development.** There is nothing to install yet. So far it can record process
starts and file facts at a [measured cost](docs/bench.md) of 0.2% of one CPU core. The design
document, in Italian, is in
[docs/superpowers/specs](docs/superpowers/specs/2026-12-27-tripwarden-design.md).

## Limits

Tripwarden reacts within seconds; it does not block a program before it starts. Malware with
administrator rights can stop it. It does not replace backups, updates or Defender.

## Build and test

The Rust version is pinned in `rust-toolchain.toml`.

```sh
cargo test                # portable crates, on any system
cargo test --workspace    # everything, on Windows
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

Tests marked `ignored` need administrator rights. `scenarios/` holds invented event
sequences: no real malware is used or stored here.

Once per clone, to refuse commits with unformatted Rust:

```sh
git config core.hooksPath .githooks
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
