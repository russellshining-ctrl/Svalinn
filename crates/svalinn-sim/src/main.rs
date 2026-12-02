#![forbid(unsafe_code)]
use clap::Parser;
use svalinn_sim::Cli;
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match Cli::parse().run().await {
        Ok(result) => {
            println!("{result}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"ok":false,"error":format!("{e:#}")})
            );
            std::process::ExitCode::FAILURE
        }
    }
}
