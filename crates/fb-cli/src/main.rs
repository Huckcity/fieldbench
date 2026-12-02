mod cmd_assert;
mod cmd_demo;
mod cmd_diag;
mod cmd_license;
mod cmd_live;
mod cmd_schema;
mod cmd_serve;
mod cmd_sim;
mod cmd_trace;
mod output;

use clap::{Parser, Subcommand};
use output::{CliOutcome, CliResult};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "fieldbench",
    version = fb_core::FIELDBENCH_VERSION,
    about = "Fieldbench bus engineering platform CLI — simulate, decode, diagnose, lint, and assert vehicle & industrial buses"
)]
struct Cli {
    /// Run walking-skeleton encode/decode smoke check
    #[arg(long)]
    smoke: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Bus database engine: lint, inspect, bit-layout, schedulability, convert, diff, J1939
    Schema(cmd_schema::SchemaArgs),
    /// Wire codec & binary trace logs: decode, convert, stats, diff, filter
    Trace(cmd_trace::TraceArgs),
    /// Deterministic bus simulator, 6-ECU EV-600 digital twin, Restbus, and CAPL transpiler
    Sim(cmd_sim::SimArgs),
    /// ISO 14229-1 UDS diagnostics, ISO-TP flashing, OBD-II Mode 01, and campaign sequencer
    Diag(cmd_diag::DiagArgs),
    /// Signal Temporal Logic (STL/MTL) compliance runner & CI report exporter
    Assert(cmd_assert::AssertArgs),
    /// Live bus discovery, trace replay transport, and UDP-CAN/SLCAN bridge verification
    Live(cmd_live::LiveArgs),
    /// Start the Fieldbench Team Trace Hub & billing server
    Serve(cmd_serve::ServeArgs),
    /// Offline Ed25519 license status, verification, activation, and sandbox key minting
    License(cmd_license::LicenseArgs),
    /// Flagship 1-command end-to-end EV-600 platform demonstration across all engines
    Demo(cmd_demo::DemoArgs),
}

fn run_smoke() {
    let mut msg = fb_core::MessageDef::new(0x101, "WalkingSkeleton", 8);
    msg.signals.push(fb_core::SignalDef::new("Torque", 0, 16));
    let mut vals = std::collections::BTreeMap::new();
    vals.insert("Torque".to_string(), 250.0);
    let frame = fb_codec::encode_frame(&msg, &vals, 1_000_000, 0).expect("encode");
    let decoded = fb_codec::decode_frame_with_msg(&frame, &msg).expect("decode");
    assert_eq!(decoded.signals[0].physical, 250.0);
    println!(
        "fieldbench {} walking-skeleton OK (id=0x{:X} Torque={})",
        fb_core::FIELDBENCH_VERSION,
        frame.id,
        decoded.signals[0].physical
    );
}

fn dispatch(cli: Cli) -> CliResult {
    if cli.smoke {
        run_smoke();
        return Ok(CliOutcome::Ok);
    }

    let Some(cmd) = cli.command else {
        println!(
            "fieldbench {} — run with --help",
            fb_core::FIELDBENCH_VERSION
        );
        return Ok(CliOutcome::Ok);
    };

    match cmd {
        Command::Schema(args) => cmd_schema::run(args),
        Command::Trace(args) => cmd_trace::run(args),
        Command::Sim(args) => cmd_sim::run(args),
        Command::Diag(args) => cmd_diag::run(args),
        Command::Assert(args) => cmd_assert::run(args),
        Command::Live(args) => cmd_live::run(args),
        Command::Serve(args) => cmd_serve::run(args),
        Command::License(args) => cmd_license::run(args),
        Command::Demo(args) => cmd_demo::run(args),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(CliOutcome::Ok) => ExitCode::SUCCESS,
        Ok(CliOutcome::Exit(code)) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
