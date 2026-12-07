//! Double-clickable desktop launcher (`SyborfSentinel.exe`) for Syborf Sentinel™.
//!
//! When double-clicked with no arguments, starts the live user-mode endpoint
//! monitor alongside the local Security Console (`http://127.0.0.1:7845/`) and
//! opens the default browser automatically. Defaults to safe `Simulation`
//! mode unless `--enforce` is passed.

use sentinel_cli::dashboard::run_dashboard_cmd;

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

    let mut dash_args = vec!["--with-monitor".to_owned()];
    if !user_args.iter().any(|a| a == "--no-browser") {
        dash_args.push("--open".to_owned());
    }
    dash_args.extend(user_args.into_iter().filter(|a| a != "--no-browser"));

    let code = run_dashboard_cmd(&dash_args);
    if code != 0 {
        std::process::exit(code);
    }
}
