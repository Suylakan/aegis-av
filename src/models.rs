use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThreatLevel {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionFinding {
    pub category: String,
    pub rule_name: String,
    pub description: String,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub is_pe: bool,
    pub is_64bit: bool,
    pub section_count: usize,
    pub max_section_entropy: f64,
    pub suspicious_imports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub entropy: f64,
    pub score: u32,
    pub verdict: ThreatLevel,
    pub findings: Vec<DetectionFinding>,
    pub pe_info: Option<PeInfo>,
    pub scanned_at: DateTime<Utc>,
    pub auto_quarantined: bool,
    #[serde(default)]
    pub digitally_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullScanStatus {
    pub running: bool,
    pub mode: String,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub skipped_files: u64,
    #[serde(default)]
    pub signed_safe_count: u64,
    #[serde(default)]
    pub cached_hits: u64,
    pub current_file: String,
    pub elapsed_secs: u64,
    pub finished: bool,
    pub cancelled: bool,
    pub threats: Vec<ScanReport>,
}

impl Default for FullScanStatus {
    fn default() -> Self {
        Self {
            running: false,
            mode: "none".to_string(),
            files_scanned: 0,
            threats_found: 0,
            skipped_files: 0,
            signed_safe_count: 0,
            cached_hits: 0,
            current_file: String::new(),
            elapsed_secs: 0,
            finished: false,
            cancelled: false,
            threats: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnedProcess {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxReport {
    pub run_id: String,
    pub target_path: String,
    pub isolation_mode: String,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub exit_code: Option<u32>,
    pub spawned_processes: Vec<SpawnedProcess>,
    pub created_files: Vec<String>,
    pub modified_files: Vec<String>,
    #[serde(default)]
    pub network_attempts: Vec<String>,
    #[serde(default)]
    pub captured_output: String,
    pub findings: Vec<DetectionFinding>,
    pub score: u32,
    pub verdict: ThreatLevel,
    pub executed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub file_size: u64,
    pub reason: String,
    pub threat_level: ThreatLevel,
    pub quarantined_at: DateTime<Utc>,
    pub vault_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherEvent {
    pub timestamp: DateTime<Utc>,
    pub file_path: String,
    pub verdict: ThreatLevel,
    pub score: u32,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub rule_name: String,
    pub target_type: String, // "app", "ip", "port"
    pub target: String,
    pub direction: String, // "both", "in", "out"
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    #[serde(default)]
    pub is_suspicious: bool,
    #[serde(default)]
    pub threat_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallOverview {
    pub is_admin: bool,
    pub rules: Vec<FirewallRule>,
    pub connections: Vec<NetworkConnection>,
    #[serde(default)]
    pub c2_ip_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsCacheEntry {
    pub domain: String,
    pub ip: String,
    pub suspicious: bool,
    pub reason: Option<String>,
}
