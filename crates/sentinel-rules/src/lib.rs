//! Detection Engine for Syborf Sentinel™.
//!
//! Defines the [`DetectionRule`] trait, [`RuleRegistry`], [`RuleLoader`],
//! severity scoring ([`ThreatSeverity`]), and built-in behavioral rules.

use sentinel_events::{EventType, SecurityEvent};

/// Threat severity classification emitted by detection rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatSeverity {
    /// Returns a canonical uppercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// MITRE-aligned threat category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatClassification {
    Benign,
    Execution,
    DefenseEvasion,
    CredentialAccess,
    Impact,
    Persistence,
}

impl ThreatClassification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "Benign",
            Self::Execution => "Execution",
            Self::DefenseEvasion => "DefenseEvasion",
            Self::CredentialAccess => "CredentialAccess",
            Self::Impact => "Impact",
            Self::Persistence => "Persistence",
        }
    }
}

/// Evaluation outcome of a single [`DetectionRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionResult {
    pub matched: bool,
    pub rule_id: String,
    pub severity: ThreatSeverity,
    pub score: u8,
    pub classification: ThreatClassification,
    pub detail: String,
}

impl DetectionResult {
    fn benign(rule_id: &str) -> Self {
        Self {
            matched: false,
            rule_id: rule_id.to_owned(),
            severity: ThreatSeverity::Low,
            score: 0,
            classification: ThreatClassification::Benign,
            detail: String::new(),
        }
    }
}

/// Core trait implemented by every behavioral/heuristic rule.
pub trait DetectionRule: Send + Sync {
    fn id(&self) -> &str;
    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult;
}

/// Detects encoded or obfuscated PowerShell invocations.
pub struct EncodedPowerShellRule;

impl DetectionRule for EncodedPowerShellRule {
    fn id(&self) -> &str {
        "RULE.ENCODED_POWERSHELL"
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let norm = event.normalized();
        let is_ps = matches!(norm.process_name.as_str(), "powershell.exe" | "pwsh.exe");
        let lower_path = norm.path.to_ascii_lowercase();
        if (is_ps || matches!(norm.event_type, EventType::ScriptExecute))
            && (lower_path.contains("-encodedcommand")
                || lower_path.contains(" -enc ")
                || lower_path.contains("frombase64string"))
        {
            return DetectionResult {
                matched: true,
                rule_id: self.id().into(),
                severity: ThreatSeverity::High,
                score: 80,
                classification: ThreatClassification::Execution,
                detail: "Obfuscated or Base64-encoded PowerShell execution detected".into(),
            };
        }
        DetectionResult::benign(self.id())
    }
}

/// Detects suspicious script interpreters executing from user-writable paths or inline download cradles.
pub struct SuspiciousScriptExecutionRule;

impl DetectionRule for SuspiciousScriptExecutionRule {
    fn id(&self) -> &str {
        "RULE.SUSPICIOUS_SCRIPT_EXEC"
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let norm = event.normalized();
        let is_script_host = matches!(
            norm.process_name.as_str(),
            "wscript.exe" | "cscript.exe" | "mshta.exe" | "powershell.exe" | "pwsh.exe"
        );
        let lower = norm.path.to_ascii_lowercase();
        let suspicious_path = lower.contains("\\appdata\\local\\temp\\")
            || lower.contains("invoke-expression")
            || lower.contains("downloadstring(")
            || lower.contains("javascript:");

        if (is_script_host || matches!(norm.event_type, EventType::ScriptExecute))
            && suspicious_path
        {
            return DetectionResult {
                matched: true,
                rule_id: self.id().into(),
                severity: ThreatSeverity::High,
                score: 75,
                classification: ThreatClassification::Execution,
                detail: format!("Suspicious script execution via '{}'", norm.process_name),
            };
        }
        DetectionResult::benign(self.id())
    }
}

/// Detects abuse of Windows Living-off-the-Land binaries (LOLBins).
pub struct LolBinRule;

impl DetectionRule for LolBinRule {
    fn id(&self) -> &str {
        "RULE.LOLBIN_ABUSE"
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let norm = event.normalized();
        let lower = norm.path.to_ascii_lowercase();
        let hit = match norm.process_name.as_str() {
            "certutil.exe" => lower.contains("-urlcache") || lower.contains("-decode"),
            "bitsadmin.exe" => lower.contains("/transfer"),
            "mshta.exe" => {
                lower.contains("http://")
                    || lower.contains("https://")
                    || lower.contains("vbscript:")
            }
            "regsvr32.exe" => lower.contains("/i:http") || lower.contains("scrobj.dll"),
            "rundll32.exe" => lower.contains("javascript:") || lower.contains("comsvcs.dll"),
            _ => false,
        };
        if hit {
            return DetectionResult {
                matched: true,
                rule_id: self.id().into(),
                severity: ThreatSeverity::High,
                score: 80,
                classification: ThreatClassification::DefenseEvasion,
                detail: format!("LOLBin proxy/download pattern in '{}'", norm.process_name),
            };
        }
        DetectionResult::benign(self.id())
    }
}

/// Detects ransomware pre-encryption shadow-copy destruction and mass-encryption extensions.
pub struct RansomwareIndicatorRule;

impl DetectionRule for RansomwareIndicatorRule {
    fn id(&self) -> &str {
        "RULE.RANSOMWARE_INDICATOR"
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let norm = event.normalized();
        let lower = norm.path.to_ascii_lowercase();
        let shadow_wipe = lower.contains("vssadmin delete shadows")
            || lower.contains("wbadmin delete catalog")
            || lower.contains("recoveryenabled no");
        let ransom_ext = matches!(
            norm.event_type,
            EventType::FileCreate | EventType::FileModify
        ) && (lower.ends_with(".locked")
            || lower.ends_with(".crypt")
            || lower.ends_with(".enc"));

        if shadow_wipe || ransom_ext {
            return DetectionResult {
                matched: true,
                rule_id: self.id().into(),
                severity: ThreatSeverity::Critical,
                score: 95,
                classification: ThreatClassification::Impact,
                detail: if shadow_wipe {
                    "Shadow-copy / recovery inhibition command detected".into()
                } else {
                    "Suspicious ransomware file-encryption extension activity".into()
                },
            };
        }
        DetectionResult::benign(self.id())
    }
}

/// Detects credential dumping indicators targeting LSASS or SAM hives.
pub struct CredentialDumpingRule;

impl DetectionRule for CredentialDumpingRule {
    fn id(&self) -> &str {
        "RULE.CREDENTIAL_DUMPING"
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let norm = event.normalized();
        let lower = norm.path.to_ascii_lowercase();
        let hit = (lower.contains("lsass")
            && (lower.contains("minidump")
                || lower.contains("procdump")
                || lower.contains("comsvcs")))
            || lower.contains("sekurlsa")
            || lower.contains("reg save hklm\\sam")
            || lower.contains("reg save hklm\\system");
        if hit {
            return DetectionResult {
                matched: true,
                rule_id: self.id().into(),
                severity: ThreatSeverity::Critical,
                score: 95,
                classification: ThreatClassification::CredentialAccess,
                detail: "Credential access indicator targeting LSASS or SAM registry hive".into(),
            };
        }
        DetectionResult::benign(self.id())
    }
}

/// Custom substring-based rule loaded dynamically via [`RuleLoader`].
pub struct KeywordRule {
    id: String,
    needle_lower: String,
    severity: ThreatSeverity,
    classification: ThreatClassification,
    detail: String,
}

impl DetectionRule for KeywordRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn evaluate(&self, event: &SecurityEvent) -> DetectionResult {
        let lower = event.path.to_ascii_lowercase();
        if lower.contains(&self.needle_lower) {
            let score = match self.severity {
                ThreatSeverity::Low => 25,
                ThreatSeverity::Medium => 50,
                ThreatSeverity::High => 75,
                ThreatSeverity::Critical => 95,
            };
            return DetectionResult {
                matched: true,
                rule_id: self.id.clone(),
                severity: self.severity,
                score,
                classification: self.classification,
                detail: self.detail.clone(),
            };
        }
        DetectionResult::benign(&self.id)
    }
}

/// Registry holding active [`DetectionRule`] implementations.
pub struct RuleRegistry {
    rules: Vec<Box<dyn DetectionRule>>,
}

impl RuleRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Registers a rule instance.
    pub fn register(&mut self, rule: Box<dyn DetectionRule>) {
        self.rules.push(rule);
    }

    /// Number of loaded rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns true if no rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluates all registered rules against `event`, returning matched results.
    pub fn evaluate_event(&self, event: &SecurityEvent) -> Vec<DetectionResult> {
        self.rules
            .iter()
            .map(|r| r.evaluate(event))
            .filter(|res| res.matched)
            .collect()
    }

    /// Computes aggregate `(max_severity, capped_score)` across matched detections.
    pub fn summarize(results: &[DetectionResult]) -> (ThreatSeverity, u8) {
        let mut max_sev = ThreatSeverity::Low;
        let mut total: u16 = 0;
        for r in results {
            if r.matched {
                if r.severity > max_sev {
                    max_sev = r.severity;
                }
                total += u16::from(r.score);
            }
        }
        (max_sev, total.min(100) as u8)
    }
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Loads default built-in rules and custom keyword rules into a [`RuleRegistry`].
pub struct RuleLoader;

impl RuleLoader {
    /// Builds a [`RuleRegistry`] preloaded with all built-in behavioral rules.
    pub fn load_default_rules() -> RuleRegistry {
        let mut reg = RuleRegistry::new();
        reg.register(Box::new(EncodedPowerShellRule));
        reg.register(Box::new(SuspiciousScriptExecutionRule));
        reg.register(Box::new(LolBinRule));
        reg.register(Box::new(RansomwareIndicatorRule));
        reg.register(Box::new(CredentialDumpingRule));
        reg
    }

    /// Appends custom keyword rules parsed from line-delimited `ID|SEVERITY|NEEDLE|DETAIL` records.
    pub fn load_custom_lines(reg: &mut RuleRegistry, spec: &str) -> usize {
        let mut added = 0usize;
        for line in spec.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(4, '|').collect();
            if parts.len() != 4 {
                continue;
            }
            let severity = match parts[1].trim().to_ascii_lowercase().as_str() {
                "critical" => ThreatSeverity::Critical,
                "high" => ThreatSeverity::High,
                "medium" => ThreatSeverity::Medium,
                _ => ThreatSeverity::Low,
            };
            reg.register(Box::new(KeywordRule {
                id: parts[0].trim().to_owned(),
                needle_lower: parts[2].trim().to_ascii_lowercase(),
                severity,
                classification: ThreatClassification::Execution,
                detail: parts[3].trim().to_owned(),
            }));
            added += 1;
        }
        added
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_encoded_powershell_and_ransomware_and_cred_dump() {
        let reg = RuleLoader::load_default_rules();
        assert_eq!(reg.len(), 5);

        let ps_ev = SecurityEvent::now(
            EventType::ScriptExecute,
            10,
            "powershell.exe",
            "powershell.exe -NoP -EncodedCommand SQBFAFgA",
        );
        let ps_hits = reg.evaluate_event(&ps_ev);
        assert!(ps_hits
            .iter()
            .any(|h| h.rule_id == "RULE.ENCODED_POWERSHELL"));

        let ransom_ev = SecurityEvent::now(
            EventType::ProcessCreate,
            20,
            "cmd.exe",
            "cmd.exe /c vssadmin delete shadows /all /quiet",
        );
        let ransom_hits = reg.evaluate_event(&ransom_ev);
        assert_eq!(ransom_hits[0].severity, ThreatSeverity::Critical);

        let cred_ev = SecurityEvent::now(
            EventType::ProcessCreate,
            30,
            "rundll32.exe",
            "rundll32.exe comsvcs.dll, MiniDump lsass 620 dump.bin",
        );
        let cred_hits = reg.evaluate_event(&cred_ev);
        assert!(cred_hits
            .iter()
            .any(|h| h.rule_id == "RULE.CREDENTIAL_DUMPING"));
    }

    #[test]
    fn benign_compiler_events_do_not_match() {
        let reg = RuleLoader::load_default_rules();
        let ev = SecurityEvent::now(
            EventType::ProcessCreate,
            40,
            "rustc.exe",
            "rustc.exe --edition 2021 src/main.rs",
        );
        assert!(reg.evaluate_event(&ev).is_empty());
    }
}
