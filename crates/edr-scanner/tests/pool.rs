use edr_scanner::pool::Pool;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
#[path = "cases/pool_fixture.rs"]
mod fixture;
fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--serve")) {
        fixture::serve();
        return;
    }
    reuses_workers_and_replaces_only_the_timed_out_slot();
    println!("PASS: two persistent worker PIDs, bounded timeout, only stalled PID replaced");
}
fn reuses_workers_and_replaces_only_the_timed_out_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = std::env::current_exe().unwrap();
    // Use the existing per-dispatched-file deadline; cold process creation is
    // admitted separately, never two overlapping starts in the same pool.
    let budget = Duration::from_secs(if cfg!(windows) { 55 } else { 4 });
    let mut pool = Pool::new(worker, tmp.path().into(), budget).unwrap();
    let pair = [PathBuf::from("pid"), PathBuf::from("pid")];
    let ids = |phase: &str, r: Vec<anyhow::Result<Vec<edr_core::Alert>>>| {
        r.into_iter()
            .map(|v| {
                let err = v.unwrap_err();
                err.to_string()
                    .parse::<u32>()
                    .unwrap_or_else(|_| panic!("{phase}: worker PID expected, got {err:#}"))
            })
            .collect::<Vec<_>>()
    };
    let before = ids("cold pair", pool.scan_pair(&pair));
    assert_ne!(before[0], before[1]);
    assert_eq!(ids("hot pair", pool.scan_pair(&pair)), before);
    let start = Instant::now();
    let r = pool.scan_pair(&["stall".into(), "pid".into()]);
    assert!(r[0].as_ref().unwrap_err().to_string().contains("TIMEOUT"));
    assert!(start.elapsed() < budget + Duration::from_secs(8));
    assert_eq!(
        ids("healthy sibling", vec![r.into_iter().nth(1).unwrap()]),
        vec![before[1]]
    );
    let after = ids("replacement", pool.scan_pair(&pair));
    assert_ne!(before[0], after[0]);
    assert_eq!(before[1], after[1]);
}
