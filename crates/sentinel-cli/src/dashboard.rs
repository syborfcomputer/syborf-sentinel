use crate::commands::{extract_flag_value, load_all_rules, now_secs};
use crate::monitor::{run_monitor_loop, MonitorOptions};
use sentinel_containment::{ContainmentEngine, EnforcementMode};
use sentinel_core::live_sensor::LiveEndpointSensor;
use sentinel_policy::PolicyConfig;
use sentinel_scanner::{collect_targets, scan_parallel, scan_single_file};
use sentinel_storage::{QuarantineRecord, SqliteRepository, StorageRepository};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Syborf Sentinel™ — Endpoint Console</title>
<style>
  :root{--bg:#0b1018;--panel:#131b29;--border:#24324a;--text:#e6edf7;--muted:#8fa3bf;--accent:#38bdf8;--danger:#f87171;--warn:#fbbf24;--ok:#34d399;}
  body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);}
  header{padding:18px 28px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;background:#0e1522;}
  h1{margin:0;font-size:20px;letter-spacing:.4px;} .sub{color:var(--muted);font-size:13px;}
  main{max-width:1200px;margin:22px auto;padding:0 20px;display:grid;gap:18px;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;}
  .card,.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;}
  .metric{font-size:26px;font-weight:700;margin-top:6px;}
  .label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.7px;}
  .ok{color:var(--ok);} .warn{color:var(--warn);} .danger{color:var(--danger);}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px;}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);word-break:break-all;}
  th{color:var(--muted);font-weight:600;}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;}
  input[type=text]{flex:1;min-width:240px;padding:9px 12px;border-radius:6px;border:1px solid var(--border);background:#0b1018;color:var(--text);}
  button{padding:9px 14px;border-radius:6px;border:0;background:var(--accent);color:#04121f;font-weight:600;cursor:pointer;}
  button.sec{background:#23324b;color:var(--text);}
  pre{background:#090d14;padding:12px;border-radius:8px;overflow:auto;font-size:12px;border:1px solid var(--border);}
</style>
</head>
<body>
<header>
  <div><h1>Syborf Sentinel™ Local Security Console</h1><div class="sub">Syborf Computer · 127.0.0.1 Offline-First Console</div></div>
  <div class="row">
    <a href="/download/SyborfSentinelSetup.exe" download="SyborfSentinelSetup.exe"><button>Download Installer (.exe)</button></a>
    <a href="/download/SyborfSentinel.exe" download="SyborfSentinel.exe"><button class="sec">Download App (.exe)</button></a>
    <button class="sec" onclick="refreshState()">Refresh</button>
  </div>
</header>
<main>
  <div class="cards" id="cards"></div>
  <div class="panel">
    <div class="label">On-Demand File / Directory Scanner</div>
    <div class="row" style="margin-top:10px;">
      <input id="scanPath" type="text" placeholder="Enter local file or folder path (e.g. C:\Users\Public)">
      <button onclick="runScan()">Scan Path</button>
    </div>
    <pre id="scanOut">Ready for local file or folder scan.</pre>
  </div>
  <div class="panel">
    <div class="label">Recent Detections</div>
    <table><thead><tr><th>Severity</th><th>Score</th><th>Rule</th><th>Process</th><th>Detail</th></tr></thead><tbody id="detectionsBody"></tbody></table>
  </div>
  <div class="panel">
    <div class="label">Quarantine Vault (Reversible with SHA-256 Check)</div>
    <table><thead><tr><th>ID</th><th>Mode</th><th>Path</th><th>Reason</th><th>Action</th></tr></thead><tbody id="quarantineBody"></tbody></table>
  </div>
  <div class="panel">
    <div class="label">Recent Telemetry Events & Active Policy</div>
    <pre id="policyBox"></pre>
    <table><thead><tr><th>Timestamp</th><th>Type</th><th>PID</th><th>Process</th><th>Path</th></tr></thead><tbody id="eventsBody"></tbody></table>
  </div>
</main>
<script>
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
async function refreshState(){
  const res = await fetch('/api/state'); const d = await res.json();
  document.getElementById('cards').innerHTML = `
    <div class="card"><div class="label">Storage Engine</div><div class="metric ok">${esc(d.backend)}</div></div>
    <div class="card"><div class="label">Active Rules</div><div class="metric">${d.rules_count}</div></div>
    <div class="card"><div class="label">Live OS Processes</div><div class="metric">${d.live_processes}</div></div>
    <div class="card"><div class="label">Detections Logged</div><div class="metric ${d.detections.length?'danger':'ok'}">${d.detections.length}</div></div>
    <div class="card"><div class="label">Enforcement Capability</div><div class="metric">${d.real_enforcement_compiled?'Live + Sim':'Simulation'}</div></div>
  `;
  document.getElementById('policyBox').textContent = JSON.stringify(d.policy, null, 2);
  document.getElementById('detectionsBody').innerHTML = d.detections.map(x=>
    `<tr><td class="${x.severity==='Critical'?'danger':'warn'}">${esc(x.severity)}</td><td>${x.score}/100</td><td>${esc(x.rule_id)}</td><td>${esc(x.process_name)}</td><td>${esc(x.detail)}</td></tr>`
  ).join('') || '<tr><td colspan="5">No threats detected.</td></tr>';
  document.getElementById('quarantineBody').innerHTML = d.quarantine.map(q=>
    `<tr><td>${q.id}</td><td>${esc(q.mode)}</td><td>${esc(q.original_path)}</td><td>${esc(q.reason)}</td><td><button class="sec" onclick="restoreItem(${q.id})">Restore</button></td></tr>`
  ).join('') || '<tr><td colspan="5">Quarantine vault is empty.</td></tr>';
  document.getElementById('eventsBody').innerHTML = d.events.map(e=>
    `<tr><td>${e.timestamp}</td><td>${esc(e.type)}</td><td>${e.pid}</td><td>${esc(e.process)}</td><td>${esc(e.path)}</td></tr>`
  ).join('') || '<tr><td colspan="5">No stored events yet.</td></tr>';
}
async function runScan(){
  const p = document.getElementById('scanPath').value.trim(); if(!p) return;
  const out = document.getElementById('scanOut'); out.textContent = 'Scanning...';
  const r = await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path:p})});
  out.textContent = JSON.stringify(await r.json(), null, 2);
}
async function restoreItem(id){
  const r = await fetch('/api/quarantine/restore',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
  alert((await r.json()).message); refreshState();
}
refreshState(); setInterval(refreshState, 5000);
</script>
</body></html>
"##;

pub fn run_dashboard_cmd(args: &[String]) -> i32 {
    let mut port: u16 = 7845;
    let mut with_monitor = false;
    let mut enforce = false;
    let mut open_browser = false;
    let mut once = false;

    if let Some(val) = extract_flag_value(args, "--port").and_then(|s| s.parse::<u16>().ok()) {
        port = val;
    }
    for a in args {
        match a.as_str() {
            "--with-monitor" => with_monitor = true,
            "--enforce" => enforce = true,
            "--open" => open_browser = true,
            "--once" => once = true,
            _ => {}
        }
    }

    let addr = format!("127.0.0.1:{port}");
    let explicit_port = extract_flag_value(args, "--port").is_some();
    let (listener, bound_addr) = match TcpListener::bind(&addr) {
        Ok(l) => (l, addr.clone()),
        Err(e) => {
            if is_sentinel_already_listening(&addr) {
                let existing_url = format!("http://{addr}/");
                println!("=== Syborf Sentinel™ Local Endpoint Dashboard ===");
                println!("Console already running at : {existing_url}");
                if open_browser {
                    open_url_in_browser(&existing_url);
                }
                return 0;
            }
            if !explicit_port {
                let mut bound = None;
                for alt in (port + 1)..=(port.saturating_add(10)) {
                    let candidate = format!("127.0.0.1:{alt}");
                    if let Ok(l) = TcpListener::bind(&candidate) {
                        bound = Some((l, candidate));
                        break;
                    }
                }
                match bound {
                    Some(pair) => pair,
                    None => {
                        eprintln!("Failed to bind local dashboard at http://{addr}/: {e}");
                        return 1;
                    }
                }
            } else {
                eprintln!("Failed to bind local dashboard at http://{addr}/: {e}");
                return 1;
            }
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let monitor_handle = if with_monitor {
        let stop_bg = Arc::clone(&stop);
        Some(thread::spawn(move || {
            let opts = MonitorOptions {
                quiet: true,
                enforce,
                ..MonitorOptions::default()
            };
            let _ = run_monitor_loop(opts, stop_bg);
        }))
    } else {
        None
    };

    let url = format!("http://{bound_addr}/");
    println!("=== Syborf Sentinel™ Local Endpoint Dashboard ===");
    println!("Listening (loopback only) : {url}");
    if with_monitor {
        println!(
            "Background Live Monitor   : ACTIVE (mode={})",
            if enforce && ContainmentEngine::is_real_enforcement_compiled() {
                "Enforce"
            } else {
                "Simulation"
            }
        );
    }

    if open_browser {
        open_url_in_browser(&url);
    }

    let mut handled = 0usize;
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                handle_http_client(&mut s);
                handled += 1;
                if once && handled >= 1 {
                    break;
                }
            }
            Err(e) => {
                eprintln!("Dashboard accept error: {e}");
                break;
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    if let Some(h) = monitor_handle {
        let _ = h.join();
    }
    0
}

pub fn build_state_json() -> String {
    let rules = load_all_rules();
    let live_procs = LiveEndpointSensor::snapshot_now()
        .map(|v| v.len())
        .unwrap_or(0);
    let repo = SqliteRepository::open(SqliteRepository::default_path()).ok();

    let backend = repo.as_ref().map(|r| r.backend_name()).unwrap_or("none");
    let detections = repo
        .as_ref()
        .and_then(|r| r.query_detections(25).ok())
        .unwrap_or_default();
    let events = repo
        .as_ref()
        .and_then(|r| r.query_events(25).ok())
        .unwrap_or_default();
    let quarantine = repo
        .as_ref()
        .and_then(|r| r.query_quarantine(25).ok())
        .unwrap_or_default();
    let policy = repo
        .as_ref()
        .and_then(|r| r.load_latest_policy().ok().flatten())
        .and_then(|s| PolicyConfig::from_json(&s).ok())
        .unwrap_or_default();

    let det_json: Vec<String> = detections
        .iter()
        .map(|d| {
            format!(
                "{{\"id\":{},\"severity\":\"{}\",\"score\":{},\"rule_id\":\"{}\",\"process_name\":\"{}\",\"detail\":\"{}\"}}",
                d.id,
                json_esc(&d.severity),
                d.score,
                json_esc(&d.rule_id),
                json_esc(&d.process_name),
                json_esc(&d.detail)
            )
        })
        .collect();

    let ev_json: Vec<String> = events
        .iter()
        .map(|e| {
            format!(
                "{{\"id\":{},\"timestamp\":{},\"type\":\"{}\",\"pid\":{},\"process\":\"{}\",\"path\":\"{}\"}}",
                e.id,
                e.event.timestamp,
                json_esc(e.event.event_type.as_str()),
                e.event.process_id,
                json_esc(&e.event.process_name),
                json_esc(&e.event.path)
            )
        })
        .collect();

    let q_json: Vec<String> = quarantine
        .iter()
        .map(|q| {
            format!(
                "{{\"id\":{},\"mode\":\"{}\",\"original_path\":\"{}\",\"sha256\":\"{}\",\"reason\":\"{}\"}}",
                q.id,
                json_esc(&q.mode),
                json_esc(&q.original_path),
                json_esc(&q.sha256_hex),
                json_esc(&q.reason)
            )
        })
        .collect();

    format!(
        "{{\"backend\":\"{}\",\"rules_count\":{},\"live_processes\":{},\"real_enforcement_compiled\":{},\"policy\":{},\"detections\":[{}],\"events\":[{}],\"quarantine\":[{}]}}",
        json_esc(backend),
        rules.len(),
        live_procs,
        ContainmentEngine::is_real_enforcement_compiled(),
        policy.to_json().replace('\n', " "),
        det_json.join(","),
        ev_json.join(","),
        q_json.join(",")
    )
}

fn handle_http_client(stream: &mut TcpStream) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_length = rest.trim().parse::<usize>().unwrap_or(0).min(65_536);
        }
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_bytes);
    }
    let body = String::from_utf8_lossy(&body_bytes);

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    match (method, path) {
        ("GET", "/") => {
            write_http_response(stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML)
        }
        ("GET", "/api/state") => {
            let json = build_state_json();
            write_http_response(stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/scan") => {
            let target = extract_json_field(&body, "path").unwrap_or_default();
            let resp = handle_scan_api(&target);
            write_http_response(stream, "200 OK", "application/json", &resp);
        }
        ("POST", "/api/quarantine/restore") => {
            let id = extract_json_u64(&body, "id").unwrap_or(0) as i64;
            let resp = handle_restore_api(id);
            write_http_response(stream, "200 OK", "application/json", &resp);
        }
        ("GET", "/download/SyborfSentinelSetup.exe") => {
            serve_local_binary(stream, "SyborfSentinelSetup.exe");
        }
        ("GET", "/download/SyborfSentinel.exe") => {
            serve_local_binary(stream, "SyborfSentinel.exe");
        }
        _ => write_http_response(
            stream,
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}",
        ),
    }
}

fn handle_scan_api(path_str: &str) -> String {
    let p = PathBuf::from(path_str);
    let Ok(targets) = collect_targets(&p, true) else {
        return format!(
            "{{\"error\":\"unable to enumerate path '{}'\"}}",
            json_esc(path_str)
        );
    };
    let subset: Vec<PathBuf> = targets.into_iter().take(200).collect();
    let reports = scan_parallel(&subset, 4);
    let items: Vec<String> = reports
        .into_iter()
        .filter_map(|r| r.ok())
        .map(|rep| {
            format!(
                "{{\"path\":\"{}\",\"kind\":\"{}\",\"verdict\":\"{}\",\"score\":{},\"sha256\":\"{}\"}}",
                json_esc(&rep.path.display().to_string()),
                rep.kind.as_str(),
                rep.verdict.as_str(),
                rep.risk_score,
                rep.sha256_hex
            )
        })
        .collect();
    format!(
        "{{\"scanned\":{},\"results\":[{}]}}",
        items.len(),
        items.join(",")
    )
}

fn handle_restore_api(id: i64) -> String {
    let Ok(repo) = SqliteRepository::open(SqliteRepository::default_path()) else {
        return "{\"ok\":false,\"message\":\"storage unavailable\"}".to_owned();
    };
    let records = repo.query_quarantine(500).unwrap_or_default();
    let Some(rec) = records.into_iter().find(|r| r.id == id) else {
        return format!("{{\"ok\":false,\"message\":\"quarantine record {id} not found\"}}");
    };
    let vault_path = PathBuf::from(&rec.vault_path);
    if !vault_path.is_file() {
        return format!(
            "{{\"ok\":false,\"message\":\"vault file '{}' does not exist on disk (record was simulated or already moved)\"}}",
            json_esc(&rec.vault_path)
        );
    }
    match scan_single_file(&vault_path) {
        Ok(rep) if !rec.sha256_hex.is_empty() && rep.sha256_hex != rec.sha256_hex => {
            return "{\"ok\":false,\"message\":\"SHA-256 mismatch on vault file; restore aborted\"}".to_owned();
        }
        Err(e) => {
            return format!(
                "{{\"ok\":false,\"message\":\"failed to verify vault file: {}\"}}",
                json_esc(&e.to_string())
            );
        }
        _ => {}
    }

    let mode = if ContainmentEngine::is_real_enforcement_compiled() {
        EnforcementMode::Enforce
    } else {
        EnforcementMode::Simulation
    };
    let mut eng = ContainmentEngine::new(mode);
    match eng.restore_file(
        &vault_path,
        &PathBuf::from(&rec.original_path),
        "dashboard-restore",
    ) {
        Ok(act) => {
            let _ = repo.save_quarantine_record(&QuarantineRecord {
                id: 0,
                timestamp: now_secs(),
                original_path: rec.original_path,
                vault_path: rec.vault_path,
                sha256_hex: rec.sha256_hex,
                mode: if act.executed {
                    "Restored".into()
                } else {
                    "SimulatedRestore".into()
                },
                reason: "dashboard-restore".into(),
            });
            format!("{{\"ok\":true,\"message\":\"{}\"}}", json_esc(&act.detail))
        }
        Err(e) => format!(
            "{{\"ok\":false,\"message\":\"{}\"}}",
            json_esc(&e.to_string())
        ),
    }
}

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    write_http_bytes(stream, status, content_type, None, body.as_bytes());
}

fn write_http_bytes(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    download_name: Option<&str>,
    body: &[u8],
) {
    let disp = download_name
        .map(|n| format!("Content-Disposition: attachment; filename=\"{n}\"\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{disp}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn serve_local_binary(stream: &mut TcpStream, filename: &str) {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(filename));
            if let Some(root) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(root.join("dist").join(filename));
                candidates.push(root.join("target").join("release").join(filename));
            }
        }
    }
    candidates.push(PathBuf::from("dist").join(filename));

    for c in candidates {
        if c.is_file() {
            if let Ok(bytes) = std::fs::read(&c) {
                write_http_bytes(
                    stream,
                    "200 OK",
                    "application/octet-stream",
                    Some(filename),
                    &bytes,
                );
                return;
            }
        }
    }
    write_http_response(
        stream,
        "404 Not Found",
        "application/json",
        "{\"error\":\"executable not staged locally; run scripts/build-exe.ps1\"}",
    );
}

fn is_sentinel_already_listening(addr: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(800)));
    let req = format!("GET /api/state HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => String::from_utf8_lossy(&buf[..n]).contains("\"rules_count\""),
        _ => false,
    }
}

#[cfg(windows)]
fn open_url_in_browser(url: &str) {
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

#[cfg(not(windows))]
fn open_url_in_browser(_url: &str) {}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn extract_json_field(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let stripped = after.strip_prefix('"')?;
    let mut out = String::new();
    let mut escape = false;
    for ch in stripped.chars() {
        if escape {
            out.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' {
            escape = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_dashboard_state_and_parses_request_fields() {
        let json = build_state_json();
        assert!(json.contains("\"rules_count\""));
        assert!(json.contains("\"live_processes\""));
        assert_eq!(
            extract_json_field("{\"path\":\"C:\\\\Temp\\\\a.exe\"}", "path").as_deref(),
            Some("C:\\Temp\\a.exe")
        );
        assert_eq!(extract_json_u64("{\"id\": 42}", "id"), Some(42));
    }
}
