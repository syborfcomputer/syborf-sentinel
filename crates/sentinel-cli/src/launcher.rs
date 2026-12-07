//! Double-clickable desktop launcher (`SyborfSentinel.exe`) for Syborf Sentinel™.
//!
//! When double-clicked with no arguments, starts the live user-mode endpoint
//! monitor alongside the local Security Console (`http://127.0.0.1:7845/`) and
//! opens the default browser automatically. Defaults to safe `Simulation`
//! mode unless `--enforce` is passed.

use sentinel_cli::dashboard::run_dashboard_cmd;
use std::io::{self, Write};

fn main() {
    let user_args: Vec<String> = std::env::args().skip(1).collect();
    if user_args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Syborf Sentinel™ v{}\nUsage: SyborfSentinel.exe [--port 7845] [--enforce] [--no-browser]",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if user_args.iter().any(|a| a == "--version") {
        println!("Syborf Sentinel™ v{}", env!("CARGO_PKG_VERSION"));
        return;
    }

    println!("Starting Syborf Sentinel™ Local Security Console...");
    let no_browser = user_args.iter().any(|a| a == "--no-browser");
    let mut dash_args = vec!["--with-monitor".to_owned()];
    if !no_browser {
        dash_args.push("--open".to_owned());
    }
    dash_args.extend(user_args.into_iter().filter(|a| a != "--no-browser"));

    let code = run_dashboard_cmd(&dash_args);
    if code != 0 {
        eprintln!("\nSyborf Sentinel exited with code {code}.");
        if !no_browser {
            print!("Press Enter to close...");
            let _ = io::stdout().flush();
            let mut dummy = String::new();
            let _ = io::stdin().read_line(&mut dummy);
        }
        std::process::exit(code);
    }
}
