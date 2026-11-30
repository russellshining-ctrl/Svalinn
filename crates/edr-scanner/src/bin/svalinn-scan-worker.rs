#![forbid(unsafe_code)]
fn main() -> anyhow::Result<()> {
    edr_scanner::worker_main()
}
