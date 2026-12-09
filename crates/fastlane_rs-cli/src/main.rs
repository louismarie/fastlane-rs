#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "fastlane-rs",
    version,
    about = "Single-binary Rust reimplementation of Fastlane for iOS and Android CI/CD pipelines."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("fastlane-rs targeting compatibility with fastlane/fastlane (Ruby)");
    } else {
        println!("fastlane-rs v0.1.0 — run `cargo run -p fastlane_rs-parity -- verify` for the differential parity harness.");
    }
}
