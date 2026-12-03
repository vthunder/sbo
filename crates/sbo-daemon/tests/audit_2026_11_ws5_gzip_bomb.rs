//! AUDIT-2026-11 W5-5 (gzip bomb), split out of `audit_2026_11_ws5.rs`.
//!
//! The peak-allocation meter below is a process-wide `#[global_allocator]`,
//! so sibling tests running in parallel in the same binary would inflate the
//! peak (flaky). This binary holds exactly ONE test: nothing else allocates
//! while it measures.

use std::sync::atomic::{AtomicUsize, Ordering};

struct Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl std::alloc::GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = std::alloc::System.alloc(l);
        if !p.is_null() {
            let live = LIVE.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        std::alloc::System.dealloc(p, l)
    }
}

#[global_allocator]
static GLOBAL: Meter = Meter;

fn reset_peak() {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

/// AUDIT-2026-11 W5-5: `decode_snapshot_payload` inflates through a capped
/// reader (`MAX_SNAPSHOT_BYTES`, buffer sized once): a ~260 KiB body that
/// claims 256 MiB is refused without being materialized. Reachable from any
/// serving node during bootstrap and from local snapshot files (I36).
#[test]
fn snapshot_decode_rejects_a_gzip_bomb_without_inflating_it() {
    const BOMB: usize = 256 * 1024 * 1024;
    let gz = gzip(&vec![0u8; BOMB]);
    assert!(gz.len() < 1024 * 1024, "bomb compressed to {} bytes", gz.len());
    reset_peak();
    let before = PEAK.load(Ordering::Relaxed);
    let res = sbo_daemon::snapshot::decode_snapshot_payload(&gz);
    let peak = PEAK.load(Ordering::Relaxed) - before;
    assert!(res.is_err());
    assert!(peak < 64 * 1024 * 1024, "decoder allocated {} MiB for a {} KiB body", peak >> 20, gz.len() >> 10);
}
