//! Speed and memory on a large file. Run in release, with peak memory reported by the system:
//!
//! ```text
//! cargo test --release -p tripwarden-quarantine --test large -- --ignored --nocapture
//! ```
//!
//! `TRIPWARDEN_LARGE_BYTES` changes the size, to see that memory does not follow it.

mod common;

use std::fs::File;
use std::io::{self, Read};
use std::time::Instant;

use common::*;
use sha2::Digest;
use tripwarden_core::Sha256;
use tripwarden_quarantine::{open, seal};

#[test]
#[ignore = "writes a gigabyte to the temporary folder"]
fn large_file() {
    let size: u64 = std::env::var("TRIPWARDEN_LARGE_BYTES")
        .map_or(Ok(1 << 30), |text| text.parse())
        .unwrap();
    let content = || io::repeat(0x41).take(size);

    let mut hasher = sha2::Sha256::new();
    let mut source = content();
    let mut block = vec![0; 64 * 1024];
    loop {
        let read = source.read(&mut block).unwrap();
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
    }
    let mut metadata = metadata(b"");
    metadata.size = size;
    metadata.sha256 = Sha256(hasher.finalize().into());

    let path = std::env::temp_dir().join(format!("tripwarden-large-{}", std::process::id()));
    let speed = |what: &str, started: Instant| {
        let seconds = started.elapsed().as_secs_f64();
        let mib = size as f64 / f64::from(1 << 20);
        println!(
            "{what}: {mib:.0} MiB in {seconds:.2} s, {:.0} MiB/s",
            mib / seconds
        );
    };

    let started = Instant::now();
    seal(content(), &metadata, &[], KEY, io::sink()).unwrap();
    speed("seal to nowhere", started);

    let started = Instant::now();
    seal(content(), &metadata, &[], KEY, File::create(&path).unwrap()).unwrap();
    speed("seal to disk", started);

    let started = Instant::now();
    let opened = open(File::open(&path).unwrap(), io::sink());
    speed("open from disk", started);

    std::fs::remove_file(&path).unwrap();
    assert_eq!(opened.unwrap().metadata, metadata);
}
