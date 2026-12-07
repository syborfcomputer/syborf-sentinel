//! Self-extracting Windows Installer (`SyborfSentinelSetup.exe`) for Syborf Sentinel™.

use sentinel_scanner::scan_bytes;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

include!(concat!(env!("OUT_DIR"), "/embedded_payload.rs"));

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let silent = args.iter().any(|a| a == "--silent" || a == "-s");
    let launch_after = args.iter().any(|a| a == "--launch");
    let uninstall = args.iter().any(|a| a == "--uninstall");
    let custom_dir = extract_dir_arg(&args);
    let install_dir = custom_dir.clone().unwrap_or_else(default_install_dir);

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Syborf Sentinel™ Setup v{}\n\
             Usage: SyborfSentinelSetup.exe [--dir <install_path>] [--silent] [--launch] [--uninstall]",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }

    if uninstall {
        if let Err(e) = perform_uninstall(&install_dir) {
            eprintln!("Uninstall failed: {e}");
            std::process::exit(1);
        }
        println!("Syborf Sentinel removed from {}", install_dir.display());
        return;
    }

    println!("======================================================");
    println!("  Syborf Sentinel™ Setup v{}", env!("CARGO_PKG_VERSION"));
    println!("  Syborf Computer · Chief Architect: Festus Wemwen Isibor");
    println!("======================================================");

    if PAYLOAD_FILES.is_empty() {
        eprintln!(
            "Installer binary was built without embedded payload (set SENTINEL_PAYLOAD_DIR via scripts/build-exe.ps1)."
        );
        std::process::exit(2);
    }

    println!("Target Directory : {}", install_dir.display());
    if let Err(e) = install_payload(&install_dir, PAYLOAD_FILES) {
        eprintln!("Installation failed: {e}");
        pause_if_interactive(silent);
        std::process::exit(1);
    }

    if custom_dir.is_none() {
        create_desktop_shortcut(&install_dir);
    }
    println!("\nInstallation complete!");
    println!(
        "Launch anytime via Desktop shortcut or: {}",
        install_dir.join("SyborfSentinel.exe").display()
    );

    let should_launch = if launch_after {
        true
    } else if silent {
        false
    } else {
        prompt_launch()
    };

    if should_launch {
        let exe = install_dir.join("SyborfSentinel.exe");
        if exe.is_file() {
            launch_detached(&exe, install_dir.as_path());
        }
    }
}

#[cfg(windows)]
fn launch_detached(exe: &Path, work_dir: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let _ = Command::new(exe)
        .current_dir(work_dir)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn();
}

#[cfg(not(windows))]
fn launch_detached(exe: &Path, work_dir: &Path) {
    let _ = Command::new(exe).current_dir(work_dir).spawn();
}

pub fn install_payload(install_dir: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    fs::create_dir_all(install_dir)?;
    for &(name, bytes) in files {
        let dest = install_dir.join(name);
        if let Err(err) = fs::write(&dest, bytes) {
            // If an existing executable is currently running, move it aside to *.old and retry.
            let old = install_dir.join(format!("{name}.old"));
            let _ = fs::remove_file(&old);
            if fs::rename(&dest, &old).is_ok() {
                fs::write(&dest, bytes)?;
            } else {
                return Err(err);
            }
        }
        let report = scan_bytes(&dest, bytes);
        println!(
            "  [OK] Installed {:<24} ({:>8} bytes, sha256={}..)",
            name,
            bytes.len(),
            &report.sha256_hex[..report.sha256_hex.len().min(12)]
        );
    }
    Ok(())
}

fn perform_uninstall(install_dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let lnk = PathBuf::from(profile)
                .join("Desktop")
                .join("Syborf Sentinel.lnk");
            let _ = fs::remove_file(lnk);
        }
    }
    if install_dir.exists() {
        fs::remove_dir_all(install_dir)?;
    }
    Ok(())
}

fn default_install_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Programs").join("SyborfSentinel")
}

fn extract_dir_arg(args: &[String]) -> Option<PathBuf> {
    args.windows(2)
        .find(|w| w[0] == "--dir")
        .map(|w| PathBuf::from(&w[1]))
}

#[cfg(windows)]
fn create_desktop_shortcut(install_dir: &Path) {
    let exe = install_dir.join("SyborfSentinel.exe");
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return;
    };
    let lnk = PathBuf::from(profile)
        .join("Desktop")
        .join("Syborf Sentinel.lnk");
    let script = format!(
        "try {{ $ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.Description = 'Syborf Sentinel Local Security Console'; $s.Save() }} catch {{}}",
        lnk.display().to_string().replace('\'', "''"),
        exe.display().to_string().replace('\'', "''"),
        install_dir.display().to_string().replace('\'', "''")
    );
    let _ = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .status();
}

#[cfg(not(windows))]
fn create_desktop_shortcut(_install_dir: &Path) {}

fn prompt_launch() -> bool {
    print!("\nLaunch Syborf Sentinel Console now? [Y/n]: ");
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() {
        let trimmed = input.trim().to_ascii_lowercase();
        return trimmed.is_empty() || trimmed == "y" || trimmed == "yes";
    }
    false
}

fn pause_if_interactive(silent: bool) {
    if !silent {
        print!("Press Enter to close...");
        let _ = io::stdout().flush();
        let mut dummy = String::new();
        let _ = io::stdin().read_line(&mut dummy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn install_payload_writes_and_hashes_files() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sentinel_setup_test_{nanos}"));
        let sample: &[(&str, &[u8])] = &[("test.bin", b"Syborf Sentinel installer test")];
        install_payload(&dir, sample).expect("install payload");
        assert_eq!(
            fs::read(dir.join("test.bin")).unwrap(),
            b"Syborf Sentinel installer test"
        );
        perform_uninstall(&dir).expect("uninstall payload");
        assert!(!dir.exists());
    }
}
