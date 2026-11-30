#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--version")])
    {
        println!("Svalinn {} (workspace preview)", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Svalinn: workspace preview; only --version is implemented.");
    std::process::ExitCode::from(2)
}
