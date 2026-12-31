#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod bridge;
#[cfg(windows)]
mod integrations;
#[cfg(windows)]
mod intel;
#[cfg(windows)]
mod library;
#[cfg(windows)]
mod observer;
#[cfg(windows)]
use sentineltrace::{source, store};
#[cfg(windows)]
mod locale;
#[cfg(all(windows, test))]
mod tests;
#[cfg(windows)]
mod window;

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "SentinelTrace Desktop v1.1 requires Windows. Use sentineltrace --analyze for offline timelines."
    );
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "--collector") {
        if args.len() == 3
            && let Ok(parent) = args[1].to_string_lossy().parse()
            && bridge::collector(parent, &args[2].to_string_lossy()).is_ok()
        {
            return ExitCode::SUCCESS;
        }
        return ExitCode::FAILURE;
    }
    locale::select("");
    if let Err(e) = window::run(args) {
        rfd::MessageDialog::new()
            .set_title("SentinelTrace Desktop")
            .set_description(e.to_string())
            .set_level(rfd::MessageLevel::Error)
            .show();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
