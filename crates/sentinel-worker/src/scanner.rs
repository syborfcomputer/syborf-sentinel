//! Static heuristics and indicator inspection run inside `sentinel-worker`.

use crate::pe::{self, DLL_CHAR_DYNAMIC_BASE, DLL_CHAR_NX_COMPAT};
use crate::sha256;
use sentinel_ipc::{Finding, ScanResponse, Verdict};

const PACKER_SECTION_NAMES: &[&str] = &["UPX0", "UPX1", ".upx", ".aspack", ".themida", ".vmp0"];

const INJECTION_INDICATORS: &[&[u8]] = &[
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtUnmapViewOfSection",
];

const SCRIPT_ABUSE_INDICATORS: &[&[u8]] = &[
    b"-EncodedCommand",
    b"Invoke-Expression",
    b"vssadmin delete shadows",
    b"FromBase64String",
];

/// Inspects raw file bytes and returns a structured [`ScanResponse`].
pub fn analyze_bytes(request_id: u64, path: &str, data: &[u8]) -> ScanResponse {
    let sha256_hex = sha256::digest_hex(data);
    let entropy = pe::shannon_entropy(data);
    let mut findings = Vec::new();
    let mut is_pe = false;

    match pe::parse_pe(data) {
        Ok(Some(info)) => {
            is_pe = true;
            inspect_pe(&info, &mut findings);
        }
        Ok(None) => {}
        Err(err) => {
            findings.push(Finding {
                code: "PE.MALFORMED_HEADER".into(),
                severity: 45,
                detail: format!("MZ-prefixed file has malformed PE headers: {err:?}"),
            });
            return ScanResponse {
                request_id,
                verdict: Verdict::Unparseable,
                risk_score: 45,
                sha256_hex,
                entropy,
                is_pe: false,
                findings,
            };
        }
    }

    if entropy >= 7.4 && is_pe {
        findings.push(Finding {
            code: "FILE.HIGH_ENTROPY_PE".into(),
            severity: 30,
            detail: format!("Overall PE Shannon entropy is {entropy:.2} (likely packed/encrypted)"),
        });
    }

    let inj_hits = count_subslice_hits(data, INJECTION_INDICATORS);
    if inj_hits >= 2 {
        findings.push(Finding {
            code: "STATIC.PROCESS_INJECTION_APIS".into(),
            severity: 25,
            detail: format!("Found {inj_hits} process-injection API indicator strings"),
        });
    }

    let script_hits = count_subslice_hits_ci(data, SCRIPT_ABUSE_INDICATORS);
    if script_hits >= 2 {
        findings.push(Finding {
            code: "STATIC.SCRIPT_ABUSE_PATTERNS".into(),
            severity: 40,
            detail: format!("Found {script_hits} high-risk script/ransomware command indicators"),
        });
    }

    let total: u16 = findings.iter().map(|f| u16::from(f.severity)).sum();
    let risk_score = total.min(100) as u8;
    let verdict = if risk_score >= 70 {
        Verdict::Malicious
    } else if risk_score >= 30 {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    let _ = path;
    ScanResponse {
        request_id,
        verdict,
        risk_score,
        sha256_hex,
        entropy,
        is_pe,
        findings,
    }
}

fn inspect_pe(info: &pe::PeInfo, findings: &mut Vec<Finding>) {
    if (info.dll_characteristics & DLL_CHAR_DYNAMIC_BASE) == 0 {
        findings.push(Finding {
            code: "PE.NO_ASLR".into(),
            severity: 10,
            detail: "PE binary does not opt into ASLR (DYNAMIC_BASE)".into(),
        });
    }
    if (info.dll_characteristics & DLL_CHAR_NX_COMPAT) == 0 {
        findings.push(Finding {
            code: "PE.NO_DEP".into(),
            severity: 10,
            detail: "PE binary does not opt into DEP/NX (NX_COMPAT)".into(),
        });
    }

    for sec in &info.sections {
        if PACKER_SECTION_NAMES
            .iter()
            .any(|p| sec.name.eq_ignore_ascii_case(p))
        {
            findings.push(Finding {
                code: "PE.PACKER_SECTION".into(),
                severity: 25,
                detail: format!("Known packer/protector section name: {}", sec.name),
            });
        }
        if sec.is_rwx() && sec.entropy >= 6.8 {
            findings.push(Finding {
                code: "PE.RWX_HIGH_ENTROPY".into(),
                severity: 45,
                detail: format!(
                    "Section '{}' is writable+executable (RWX) with entropy {:.2}",
                    sec.name, sec.entropy
                ),
            });
        } else if sec.is_rwx() {
            findings.push(Finding {
                code: "PE.RWX_SECTION".into(),
                severity: 20,
                detail: format!("Section '{}' is writable+executable (RWX)", sec.name),
            });
        }
    }
}

fn count_subslice_hits(haystack: &[u8], needles: &[&[u8]]) -> usize {
    needles
        .iter()
        .filter(|needle| haystack.windows(needle.len()).any(|w| w == **needle))
        .count()
}

fn count_subslice_hits_ci(haystack: &[u8], needles: &[&[u8]]) -> usize {
    needles
        .iter()
        .filter(|needle| {
            haystack
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_pe(
        sec_name: &[u8],
        sec_chars: u32,
        payload: &[u8],
        dll_chars: u16,
    ) -> Vec<u8> {
        let lfanew: usize = 0x40;
        let coff_off = lfanew + 4;
        let opt_off = coff_off + 20;
        let opt_size: usize = 112;
        let sec_off = opt_off + opt_size;
        let raw_ptr: usize = 0x200;

        let mut buf = vec![0u8; raw_ptr + payload.len()];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&(lfanew as u32).to_le_bytes());

        buf[lfanew..coff_off].copy_from_slice(b"PE\0\0");
        buf[coff_off..coff_off + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        buf[coff_off + 2..coff_off + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        buf[coff_off + 16..coff_off + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());

        buf[opt_off..opt_off + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        buf[opt_off + 68..opt_off + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI
        buf[opt_off + 70..opt_off + 72].copy_from_slice(&dll_chars.to_le_bytes());

        let name_len = sec_name.len().min(8);
        buf[sec_off..sec_off + name_len].copy_from_slice(&sec_name[..name_len]);
        buf[sec_off + 8..sec_off + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[sec_off + 16..sec_off + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[sec_off + 20..sec_off + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        buf[sec_off + 36..sec_off + 40].copy_from_slice(&sec_chars.to_le_bytes());

        buf[raw_ptr..].copy_from_slice(payload);
        buf
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..len {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            out.push((x >> 24) as u8);
        }
        out
    }

    #[test]
    fn clean_pe_passes() {
        let code = vec![0x90u8; 512];
        let pe = build_minimal_pe(
            b".text",
            0x6000_0020,
            &code,
            DLL_CHAR_DYNAMIC_BASE | DLL_CHAR_NX_COMPAT,
        );
        let resp = analyze_bytes(1, "clean.exe", &pe);
        assert!(resp.is_pe);
        assert_eq!(resp.verdict, Verdict::Clean);
        assert_eq!(resp.risk_score, 0);
    }

    #[test]
    fn rwx_high_entropy_pe_flagged_suspicious() {
        let payload = pseudo_random_bytes(2048);
        let pe = build_minimal_pe(
            b".text",
            pe::SCN_MEM_EXECUTE | pe::SCN_MEM_WRITE,
            &payload,
            0,
        );
        let resp = analyze_bytes(2, "rwx.exe", &pe);
        assert!(resp.is_pe);
        assert_eq!(resp.verdict, Verdict::Suspicious);
        assert_eq!(resp.risk_score, 65);
    }

    #[test]
    fn packed_upx_rwx_pe_flagged_malicious() {
        let payload = pseudo_random_bytes(2048);
        let pe = build_minimal_pe(
            b"UPX0",
            pe::SCN_MEM_EXECUTE | pe::SCN_MEM_WRITE,
            &payload,
            0,
        );
        let resp = analyze_bytes(3, "packed.exe", &pe);
        assert!(resp.is_pe);
        assert_eq!(resp.verdict, Verdict::Malicious);
        assert!(resp.risk_score >= 70);
    }

    #[test]
    fn malformed_mz_does_not_panic() {
        let resp = analyze_bytes(4, "broken.exe", b"MZ\x00\x00not_a_real_pe");
        assert_eq!(resp.verdict, Verdict::Unparseable);
    }
}
