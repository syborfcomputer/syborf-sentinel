//! Process-tree correlation and LOLBin parent-child anomaly detection.

use std::collections::HashMap;

const HIGH_RISK_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "acrord32.exe",
    "acrobat.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "wmiprvse.exe",
];

const LOLBIN_CHILDREN: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

const HIGH_RISK_CMDLINE_TOKENS: &[&str] = &[
    "-encodedcommand",
    " -enc ",
    "frombase64string",
    "invoke-expression",
    "vssadmin delete shadows",
    "downloadstring(",
    "javascript:",
];

/// Single process event tracked by the correlator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
    pub command_line: String,
}

/// Telemetry alert emitted when a suspicious parent-child or LOLBin pattern occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAlert {
    pub rule_id: String,
    pub severity: u8,
    pub chain: Vec<String>,
    pub detail: String,
}

/// Rolling in-memory process-tree correlator.
pub struct ProcessCorrelator {
    max_nodes: usize,
    nodes: HashMap<u32, ProcessNode>,
}

impl ProcessCorrelator {
    /// Creates a new correlator retaining up to `max_nodes` recent processes.
    pub fn new(max_nodes: usize) -> Self {
        Self {
            max_nodes: max_nodes.max(16),
            nodes: HashMap::new(),
        }
    }

    /// Records a process creation event and evaluates parent-child + command-line rules.
    pub fn record_spawn(&mut self, node: ProcessNode) -> Vec<ChainAlert> {
        if self.nodes.len() >= self.max_nodes {
            if let Some(&evict_pid) = self.nodes.keys().next() {
                self.nodes.remove(&evict_pid);
            }
        }
        let pid = node.pid;
        let ppid = node.ppid;
        let child_name = basename_lower(&node.image_name);
        let cmd_lower = node.command_line.to_ascii_lowercase();
        let parent_name = self
            .nodes
            .get(&ppid)
            .map(|p| basename_lower(&p.image_name));

        let mut alerts = Vec::new();
        let chain = self.build_chain(ppid, &node.image_name);

        let parent_is_risky = parent_name
            .as_deref()
            .is_some_and(|p| HIGH_RISK_PARENTS.contains(&p));
        let child_is_lolbin = LOLBIN_CHILDREN.contains(&child_name.as_str());

        if parent_is_risky && child_is_lolbin {
            alerts.push(ChainAlert {
                rule_id: "BEHAVIOR.RISKY_PARENT_LOLBIN".into(),
                severity: 65,
                chain: chain.clone(),
                detail: format!(
                    "High-risk parent '{}' spawned LOLBin '{}'",
                    parent_name.as_deref().unwrap_or("unknown"),
                    child_name
                ),
            });
        }

        let cmd_hits = HIGH_RISK_CMDLINE_TOKENS
            .iter()
            .filter(|tok| cmd_lower.contains(**tok))
            .count();
        if cmd_hits > 0 && child_is_lolbin {
            alerts.push(ChainAlert {
                rule_id: "BEHAVIOR.OBFUSCATED_LOLBIN_CMD".into(),
                severity: (30 + (cmd_hits as u8).saturating_mul(20)).min(90),
                chain,
                detail: format!(
                    "LOLBin '{}' launched with {} suspicious command-line indicator(s)",
                    child_name, cmd_hits
                ),
            });
        }

        self.nodes.insert(pid, node);
        alerts
    }

    /// Evaluates a standalone `(parent, child, command_line)` pair without prior state.
    pub fn evaluate_pair(parent: &str, child: &str, command_line: &str) -> Vec<ChainAlert> {
        let mut corr = Self::new(16);
        corr.record_spawn(ProcessNode {
            pid: 100,
            ppid: 1,
            image_name: parent.to_owned(),
            command_line: String::new(),
        });
        corr.record_spawn(ProcessNode {
            pid: 200,
            ppid: 100,
            image_name: child.to_owned(),
            command_line: command_line.to_owned(),
        })
    }

    fn build_chain(&self, mut current_ppid: u32, leaf_image: &str) -> Vec<String> {
        let mut rev = vec![basename_display(leaf_image)];
        for _ in 0..8 {
            let Some(parent) = self.nodes.get(&current_ppid) else {
                break;
            };
            rev.push(basename_display(&parent.image_name));
            if parent.ppid == 0 || parent.ppid == current_ppid {
                break;
            }
            current_ppid = parent.ppid;
        }
        rev.reverse();
        rev
    }
}

fn basename_display(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_owned()
}

fn basename_lower(path: &str) -> String {
    basename_display(path).to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_office_spawning_powershell_encoded() {
        let alerts = ProcessCorrelator::evaluate_pair(
            "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -NoP -EncodedCommand SQBFAFgA",
        );
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].rule_id, "BEHAVIOR.RISKY_PARENT_LOLBIN");
        assert_eq!(alerts[0].chain, vec!["WINWORD.EXE", "powershell.exe"]);
        assert_eq!(alerts[1].rule_id, "BEHAVIOR.OBFUSCATED_LOLBIN_CMD");
    }

    #[test]
    fn allows_normal_developer_toolchain_spawns() {
        let alerts = ProcessCorrelator::evaluate_pair(
            "C:\\Program Files\\Rust\\bin\\cargo.exe",
            "C:\\Program Files\\Rust\\bin\\rustc.exe",
            "rustc --edition 2021 src/main.rs",
        );
        assert!(alerts.is_empty());
    }
}
