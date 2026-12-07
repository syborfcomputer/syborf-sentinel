//! Policy Engine for Syborf Sentinel™.
//!
//! Parses, validates, and applies JSON security policies such as:
//! ```json
//! {
//!   "powershell": "strict",
//!   "scripts": "restricted",
//!   "network": "monitor"
//! }
//! ```

use std::fs;
use std::io;
use std::path::Path;

/// Enforcement level for an endpoint subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLevel {
    Monitor,
    Restricted,
    Strict,
    Block,
}

impl PolicyLevel {
    /// Parses a policy level string (case-insensitive).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "monitor" => Ok(Self::Monitor),
            "restricted" => Ok(Self::Restricted),
            "strict" => Ok(Self::Strict),
            "block" => Ok(Self::Block),
            other => Err(format!(
                "invalid policy level '{other}' (expected monitor, restricted, strict, or block)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Restricted => "restricted",
            Self::Strict => "strict",
            Self::Block => "block",
        }
    }
}

/// Endpoint security policy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub powershell: PolicyLevel,
    pub scripts: PolicyLevel,
    pub network: PolicyLevel,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            powershell: PolicyLevel::Restricted,
            scripts: PolicyLevel::Restricted,
            network: PolicyLevel::Monitor,
        }
    }
}

impl PolicyConfig {
    /// Serializes this policy to formatted JSON.
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"powershell\": \"{}\",\n  \"scripts\": \"{}\",\n  \"network\": \"{}\"\n}}",
            self.powershell.as_str(),
            self.scripts.as_str(),
            self.network.as_str()
        )
    }

    /// Parses a JSON policy document.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let ps = extract_json_string(json, "powershell")?;
        let scripts = extract_json_string(json, "scripts")?;
        let network = extract_json_string(json, "network")?;
        Ok(Self {
            powershell: PolicyLevel::parse(&ps)?,
            scripts: PolicyLevel::parse(&scripts)?,
            network: PolicyLevel::parse(&network)?,
        })
    }
}

/// Summary produced after applying a validated policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPolicySummary {
    pub active: PolicyConfig,
    pub encoded_powershell_blocked: bool,
    pub script_containment_active: bool,
    pub network_blocking_active: bool,
}

/// Manages loading, validation, and application of endpoint security policies.
pub struct PolicyManager {
    active: PolicyConfig,
}

impl PolicyManager {
    /// Initializes a [`PolicyManager`] with safe defaults.
    pub fn new() -> Self {
        Self {
            active: PolicyConfig::default(),
        }
    }

    /// Returns the currently active policy.
    pub fn active_policy(&self) -> &PolicyConfig {
        &self.active
    }

    /// Loads and parses a JSON policy file from `path`.
    pub fn load_policy(&self, path: &Path) -> io::Result<PolicyConfig> {
        let raw = fs::read_to_string(path)?;
        PolicyConfig::from_json(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Validates invariants on `policy` before application.
    pub fn validate_policy(&self, policy: &PolicyConfig) -> Result<(), String> {
        if policy.powershell == PolicyLevel::Monitor && policy.scripts == PolicyLevel::Block {
            return Err(
                "inconsistent policy: powershell cannot be 'monitor' while scripts is 'block'"
                    .into(),
            );
        }
        Ok(())
    }

    /// Validates and activates `policy`, returning the effective control summary.
    pub fn apply_policy(&mut self, policy: PolicyConfig) -> Result<AppliedPolicySummary, String> {
        self.validate_policy(&policy)?;
        self.active = policy.clone();
        Ok(AppliedPolicySummary {
            encoded_powershell_blocked: matches!(
                self.active.powershell,
                PolicyLevel::Restricted | PolicyLevel::Strict | PolicyLevel::Block
            ),
            script_containment_active: matches!(
                self.active.scripts,
                PolicyLevel::Restricted | PolicyLevel::Strict | PolicyLevel::Block
            ),
            network_blocking_active: matches!(
                self.active.network,
                PolicyLevel::Strict | PolicyLevel::Block
            ),
            active: self.active.clone(),
        })
    }
}

impl Default for PolicyManager {
    fn default() -> Self {
        Self::new()
    }
}

fn extract_json_string(json: &str, key: &str) -> Result<String, String> {
    let key_pat = format!("\"{key}\"");
    let key_idx = json
        .find(&key_pat)
        .ok_or_else(|| format!("missing policy key '{key}'"))?;
    let after_key = &json[key_idx + key_pat.len()..];
    let colon_idx = after_key
        .find(':')
        .ok_or_else(|| format!("expected ':' after '{key}'"))?;
    let val_start = after_key[colon_idx + 1..].trim_start();
    let Some(rest) = val_start.strip_prefix('"') else {
        return Err(format!("expected string value for '{key}'"));
    };
    let end = rest
        .find('"')
        .ok_or_else(|| format!("unterminated string value for '{key}'"))?;
    Ok(rest[..end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_validates_and_applies_json_policy() {
        let json = r#"{
  "powershell": "strict",
  "scripts": "restricted",
  "network": "monitor"
}"#;
        let parsed = PolicyConfig::from_json(json).unwrap();
        assert_eq!(parsed.powershell, PolicyLevel::Strict);
        assert_eq!(parsed.scripts, PolicyLevel::Restricted);
        assert_eq!(parsed.network, PolicyLevel::Monitor);

        let mut mgr = PolicyManager::new();
        let summary = mgr.apply_policy(parsed).unwrap();
        assert!(summary.encoded_powershell_blocked);
        assert!(summary.script_containment_active);
        assert!(!summary.network_blocking_active);
    }

    #[test]
    fn rejects_invalid_level_and_inconsistent_policy() {
        assert!(PolicyConfig::from_json(
            r#"{"powershell":"yolo","scripts":"restricted","network":"monitor"}"#
        )
        .is_err());

        let mut mgr = PolicyManager::new();
        let bad = PolicyConfig {
            powershell: PolicyLevel::Monitor,
            scripts: PolicyLevel::Block,
            network: PolicyLevel::Monitor,
        };
        assert!(mgr.apply_policy(bad).is_err());
    }
}
