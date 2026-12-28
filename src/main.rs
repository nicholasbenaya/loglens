use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use loglens::{analyze_files, AnalysisConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "loglens",
    version,
    about = "Parallel HTTP access log and anomaly detection engine"
)]
struct Cli {
    #[arg(required = true, value_name = "FILES")]
    files: Vec<PathBuf>,

    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    #[arg(long, default_value_t = 10)]
    top: usize,

    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    window_secs: u64,

    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..))]
    burst_threshold: u64,

    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..))]
    brute_threshold: u64,

    #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u64).range(1..))]
    scan_threshold: u64,

    #[arg(long, default_value_t = false)]
    fail_on_anomaly: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config = AnalysisConfig {
        top: cli.top,
        window_secs: cli.window_secs,
        burst_threshold: cli.burst_threshold,
        brute_threshold: cli.brute_threshold,
        scan_threshold: cli.scan_threshold,
    };

    let report = match analyze_files(&cli.files, &config) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    match cli.format {
        OutputFormat::Text => print!("{}", report.render_text()),
        OutputFormat::Json => match report.render_json() {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("error serializing report: {err}");
                return ExitCode::from(1);
            }
        },
    }

    if cli.fail_on_anomaly && report.has_anomalies {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
