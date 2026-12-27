//! Disk, memory and time limits with two million hashes. Run in release:
//! `cargo test --release -p tripwarden-intel --test limits -- --ignored --nocapture`.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::{Folder, fake, repeat_header};
use tripwarden_core::{Sha256, Timestamp};
use tripwarden_intel::{HashIndex, build_index};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Counts the heap bytes alive in this test binary, and their highest value.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        // SAFETY: the caller upholds the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller upholds the contract of `dealloc`.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Restarts the peak and returns the bytes alive now.
fn mark() -> usize {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.store(live, Ordering::Relaxed);
    live
}

fn peak_since(mark: usize) -> usize {
    PEAK.load(Ordering::Relaxed).saturating_sub(mark)
}

/// Held by each test: the counters are of the whole binary.
static ALONE: Mutex<()> = Mutex::new(());

const HASHES: u64 = 2_000_000;
const LOOKUPS: u64 = 10_000;
const MB: usize = 1_000_000;

#[test]
#[ignore = "builds a 2,000,000 hash index; run in release"]
fn two_million_hashes_stay_within_the_limits() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let folder = Folder::new();
    let list = folder.path().join("list.zip");
    let mut zip = ZipWriter::new(BufWriter::new(File::create(&list).unwrap()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file("full.txt", options).unwrap();
    for i in 0..HASHES {
        write!(zip, "{}\r\n", fake(i)).unwrap();
    }
    zip.finish().unwrap().flush().unwrap();

    let before = mark();
    let started = Instant::now();
    let built = build_index(File::open(&list).unwrap(), folder.path(), Timestamp(0)).unwrap();
    let build_peak = peak_since(before);
    println!("build: {:?}, peak {build_peak} bytes", started.elapsed());
    assert_eq!(built.count, HASHES);

    let size = fs::metadata(&built.path).unwrap().len();
    println!("index: {size} bytes");

    let present: Vec<Sha256> = (0..LOOKUPS).map(|i| fake(i * (HASHES / LOOKUPS))).collect();
    let absent: Vec<Sha256> = (0..LOOKUPS).map(|i| fake(HASHES + i)).collect();

    let before = mark();
    let started = Instant::now();
    let index = HashIndex::open(&built.path).unwrap();
    let open_time = started.elapsed();
    let open_peak = peak_since(before);
    let open_live = LIVE.load(Ordering::Relaxed) - before;
    println!("open: {open_time:?}, peak {open_peak} bytes, kept {open_live} bytes");

    for hash in present.iter().chain(&absent) {
        black_box(index.contains(hash).unwrap());
    }

    let before = mark();
    let (mut total, mut worst) = (Duration::ZERO, Duration::ZERO);
    for (hashes, expected) in [(&present, true), (&absent, false)] {
        for hash in hashes {
            let started = Instant::now();
            let found = index.contains(black_box(hash)).unwrap();
            let time = started.elapsed();
            assert_eq!(found, expected);
            total += time;
            worst = worst.max(time);
        }
    }
    let average = total / (2 * LOOKUPS) as u32;
    println!(
        "lookup: average {average:?}, worst {worst:?}, peak {} bytes",
        peak_since(before)
    );

    assert!(size <= 80 * MB as u64);
    assert!(build_peak <= 8 * MB);
    assert!(open_peak <= 5 * MB);
    assert!(worst <= Duration::from_millis(1));
}

#[test]
#[ignore = "measures memory; run in release"]
fn a_zip_with_many_entries_is_refused_before_they_are_loaded() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let folder = Folder::new();
    let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    // Stored, so that the file is long enough for the zip library to reserve room for every entry.
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    zip.start_file("full.txt", options).unwrap();
    for i in 0..2000 {
        writeln!(zip, "{}", fake(i)).unwrap();
    }
    let zip = zip.finish().unwrap().into_inner();
    let zip = repeat_header(&zip, 65_000, 65_000);

    let before = mark();
    let result = build_index(std::io::Cursor::new(&zip), folder.path(), Timestamp(0));
    let peak = peak_since(before);
    println!("65,000 entries: peak {peak} bytes, {result:?}");
    assert!(result.is_err());
    assert!(peak <= MB);
}

/// Real digests spread evenly. A list crowding one part of the range is made on purpose, and must
/// not decide how much memory building takes.
#[test]
#[ignore = "builds from 2,000,000 lines; run in release"]
fn a_crowded_list_does_not_decide_the_memory_taken() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let folder = Folder::new();
    let list = folder.path().join("list.txt");
    let mut out = BufWriter::new(File::create(&list).unwrap());
    for i in 0..HASHES {
        writeln!(out, "{i:064x}").unwrap();
    }
    out.flush().unwrap();

    let before = mark();
    let result = build_index(File::open(&list).unwrap(), folder.path(), Timestamp(0));
    let peak = peak_since(before);
    println!("crowded list: peak {peak} bytes, {result:?}");
    assert!(result.is_err());
    assert!(peak <= 5 * MB);
    assert_eq!(folder.files(), ["list.txt"]);

    // The most that building ever holds: one part of the range as full as it may be.
    let most = 1 << 17;
    let text: String = (0..most).map(|i| format!("{i:064x}\n")).collect();
    let before = mark();
    let built = build_index(std::io::Cursor::new(&text), folder.path(), Timestamp(0)).unwrap();
    let peak = peak_since(before);
    println!("fullest part: peak {peak} bytes");
    assert_eq!(built.count, most);
    assert!(peak <= 5 * MB);
}
