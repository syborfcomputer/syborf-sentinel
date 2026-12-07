#[cfg(windows)]
use std::process::Command;

pub const SERVICE_NAME: &str = "SyborfSentinel";

pub fn run_service_cmd(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "run" => run_service_dispatcher(),
        "install" => install_service(args),
        "uninstall" => uninstall_service(),
        "status" => query_service_status(),
        other => {
            eprintln!("Unknown `service` subcommand '{other}'. Try `run`, `install`, `uninstall`, or `status`.");
            2
        }
    }
}

#[cfg(windows)]
fn install_service(args: &[String]) -> i32 {
    let exe_path = args
        .windows(2)
        .find(|w| w[0] == "--bin")
        .map(|w| std::path::PathBuf::from(&w[1]))
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("sentinel-cli.exe"));

    let bin_cmd = format!("\"{}\" service run", exe_path.display());
    match Command::new("sc.exe")
        .args([
            "create",
            SERVICE_NAME,
            &format!("binPath= {bin_cmd}"),
            "start=",
            "auto",
            "DisplayName=",
            "Syborf Sentinel Endpoint Monitor",
        ])
        .output()
    {
        Ok(out) => {
            print!("{}", String::from_utf8_lossy(&out.stdout));
            if out.status.success() {
                println!(
                    "Service '{SERVICE_NAME}' installed. Start with `sc.exe start {SERVICE_NAME}` (Administrator required)."
                );
                0
            } else {
                eprintln!(
                    "sc.exe create failed (run from an elevated Administrator prompt): {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                1
            }
        }
        Err(e) => {
            eprintln!("Failed to execute sc.exe: {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn install_service(_args: &[String]) -> i32 {
    eprintln!("Windows SCM registration is only available on Windows hosts.");
    1
}

#[cfg(windows)]
fn uninstall_service() -> i32 {
    let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
    match Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .output()
    {
        Ok(out) => {
            print!("{}", String::from_utf8_lossy(&out.stdout));
            if out.status.success() {
                0
            } else {
                eprintln!("{}", String::from_utf8_lossy(&out.stderr));
                1
            }
        }
        Err(e) => {
            eprintln!("Failed to execute sc.exe: {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn uninstall_service() -> i32 {
    eprintln!("Windows SCM uninstallation is only available on Windows hosts.");
    1
}

#[cfg(windows)]
fn query_service_status() -> i32 {
    match Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .output()
    {
        Ok(out) => {
            print!("{}", String::from_utf8_lossy(&out.stdout));
            if !out.stderr.is_empty() {
                eprintln!("{}", String::from_utf8_lossy(&out.stderr));
            }
            if out.status.success() {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("Failed to query Windows Service '{SERVICE_NAME}': {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn query_service_status() -> i32 {
    println!("Service '{SERVICE_NAME}' SCM status is Windows-only.");
    0
}

#[cfg(windows)]
fn run_service_dispatcher() -> i32 {
    use core::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    type ServiceMainFn = extern "system" fn(u32, *mut *mut u16);
    type HandlerFn = extern "system" fn(u32);

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SERVICE_TABLE_ENTRYW {
        lpServiceName: *const u16,
        lpServiceProc: Option<ServiceMainFn>,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SERVICE_STATUS {
        dwServiceType: u32,
        dwCurrentState: u32,
        dwControlsAccepted: u32,
        dwWin32ExitCode: u32,
        dwServiceSpecificExitCode: u32,
        dwCheckPoint: u32,
        dwWaitHint: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const SERVICE_TABLE_ENTRYW) -> i32;
        fn RegisterServiceCtrlHandlerW(
            lp_service_name: *const u16,
            lp_handler_proc: HandlerFn,
        ) -> *mut c_void;
        fn SetServiceStatus(h_service_status: *mut c_void, lp_status: *mut SERVICE_STATUS) -> i32;
    }

    static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

    fn set_status(state: u32, controls: u32, check_point: u32) {
        let Some(&raw_handle) = STATUS_HANDLE.get() else {
            return;
        };
        let mut st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: check_point,
            dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
                3000
            } else {
                0
            },
        };
        unsafe {
            SetServiceStatus(raw_handle as *mut c_void, &mut st);
        }
    }

    extern "system" fn ctrl_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            set_status(SERVICE_STOP_PENDING, 0, 1);
            if let Some(flag) = STOP_FLAG.get() {
                flag.store(true, Ordering::Relaxed);
            }
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name: Vec<u16> = "SyborfSentinel\0".encode_utf16().collect();
        let h = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), ctrl_handler) };
        if h.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(h as usize);
        let stop = Arc::new(AtomicBool::new(false));
        let _ = STOP_FLAG.set(Arc::clone(&stop));

        set_status(SERVICE_START_PENDING, 0, 1);
        set_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );

        let _etw_session =
            sentinel_core::etw_consumer::EtwSessionController::try_start_realtime().ok();
        let opts = crate::monitor::MonitorOptions {
            enforce: sentinel_containment::ContainmentEngine::is_real_enforcement_compiled(),
            quiet: true,
            ..crate::monitor::MonitorOptions::default()
        };
        let _ = crate::monitor::run_monitor_loop(opts, stop);

        set_status(SERVICE_STOPPED, 0, 0);
    }

    let name: Vec<u16> = "SyborfSentinel\0".encode_utf16().collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: core::ptr::null(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        eprintln!(
            "`service run` must be started by the Windows Service Control Manager (error {}). Use `monitor` for interactive runs.",
            std::io::Error::last_os_error()
        );
        return 1;
    }
    0
}

#[cfg(not(windows))]
fn run_service_dispatcher() -> i32 {
    eprintln!("Windows Service dispatcher is only supported on Windows; use `monitor`.");
    1
}
