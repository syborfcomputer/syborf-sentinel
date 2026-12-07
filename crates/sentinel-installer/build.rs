use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=SENTINEL_PAYLOAD_DIR");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by Cargo"));
    let dest_path = out_dir.join("embedded_payload.rs");

    let mut entries = String::from("pub static PAYLOAD_FILES: &[(&str, &[u8])] = &[\n");

    if let Some(dir_os) = env::var_os("SENTINEL_PAYLOAD_DIR") {
        let dir = PathBuf::from(dir_os);
        let manifest_dir =
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");

        let ext = if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            ".exe"
        } else {
            ""
        };
        let bin_names = [
            format!("SyborfSentinel{ext}"),
            format!("sentinel-cli{ext}"),
            format!("sentinel-worker{ext}"),
        ];
        for name in &bin_names {
            let candidate = dir.join(name);
            println!("cargo:rerun-if-changed={}", candidate.display());
            if candidate.is_file() {
                let norm = candidate.display().to_string().replace('\\', "/");
                entries.push_str(&format!("    (\"{name}\", include_bytes!(\"{norm}\")),\n"));
            }
        }
        for doc in ["README.md", "LICENSE", "SECURITY.md"] {
            let candidate = repo_root.join(doc);
            if candidate.is_file() {
                let norm = candidate.display().to_string().replace('\\', "/");
                entries.push_str(&format!("    (\"{doc}\", include_bytes!(\"{norm}\")),\n"));
            }
        }
    }

    entries.push_str("];\n");
    fs::write(&dest_path, entries).expect("write embedded_payload.rs");
}
