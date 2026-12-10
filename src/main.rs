use mvpn_core::{Config, Engine, MAX_CONFIG_BYTES};
use std::{
    io::{self, Read},
    path::PathBuf,
    process::ExitCode,
};
fn read(path: &PathBuf) -> io::Result<String> {
    let mut s = String::new();
    std::fs::File::open(path)?
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut s)?;
    Ok(s)
}
#[cfg(unix)]
fn config(path: &PathBuf) -> Result<Config, Box<dyn std::error::Error>> {
    Ok(Config::parse(&read(path)?)?)
}
const USAGE: &str = "Usage: mvpn-core <check|format|run> -c FILE";
#[tokio::main]
async fn main() -> ExitCode {
    match command().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
async fn command() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let op = args.next().ok_or(USAGE)?;
    if op == "--help" || op == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    if op == "--version" {
        println!("mvpn-core {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.next().is_none_or(|a| a != "-c" && a != "--config") {
        return Err(USAGE.into());
    }
    let path = PathBuf::from(args.next().ok_or(USAGE)?);
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let json = read(&path)?;
    let cfg = Config::parse(&json)?;
    match op.to_str() {
        Some("check") => println!("configuration OK"),
        Some("format") => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(&json)?)?
        ),
        Some("run") => {
            let level = cfg
                .log_level()
                .parse::<tracing::level_filters::LevelFilter>()?;
            use tracing_subscriber::{Layer as _, prelude::*};
            let filter = tracing_subscriber::filter::Targets::new().with_target("mvpn_core", level);
            let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
            if cfg.log_timestamp() {
                tracing_subscriber::registry()
                    .with(output.with_filter(filter))
                    .init();
            } else {
                tracing_subscriber::registry()
                    .with(output.without_time().with_filter(filter))
                    .init();
            }
            let engine = Engine::start(cfg).await?;
            tracing::info!(listeners = engine.listeners().len(), "proxy ready");
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut hup = signal(SignalKind::hangup())?;
                let mut term = signal(SignalKind::terminate())?;
                loop {
                    tokio::select! {
                        _=engine.wait_stopped()=>return Err("engine stopped unexpectedly".into()),
                        _=term.recv()=>break,
                        _=tokio::signal::ctrl_c()=>break,
                        _=hup.recv()=>match config(&path){
                            Err(e)=>eprintln!("reload rejected: {e}"),
                            Ok(next)=>match engine.apply(next).await{
                                Ok(mvpn_core::Apply::Applied(rev))=>tracing::info!(revision=rev,"configuration applied"),
                                Ok(mvpn_core::Apply::RestartRequired)=>eprintln!("reload needs a restart; previous revision active"),
                                Err(_)=>eprintln!("reload failed; previous revision active"),
                            }
                        }
                    }
                }
            }
            #[cfg(windows)]
            {
                let mut interrupt = tokio::signal::windows::ctrl_c()?;
                let mut control_break = tokio::signal::windows::ctrl_break()?;
                tokio::select! {
                    _ = engine.wait_stopped() => return Err("engine stopped unexpectedly".into()),
                    _ = interrupt.recv() => {},
                    _ = control_break.recv() => {},
                }
            }
            #[cfg(not(any(unix, windows)))]
            tokio::select! {_=engine.wait_stopped()=>return Err("engine stopped unexpectedly".into()),result=tokio::signal::ctrl_c()=>result?};
            engine.shutdown().await;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
