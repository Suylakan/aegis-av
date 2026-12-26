use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use uuid::Uuid;

use crate::models::{DnsCacheEntry, FirewallOverview, FirewallRule, NetworkConnection};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x08000000;

pub fn is_elevated_admin() -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("net")
            .arg("session")
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .output();
        matches!(out, Ok(o) if o.status.success())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn resolve_process(pid: u32) -> (String, String) {
    if pid == 0 {
        return ("System Idle".to_string(), String::new());
    }
    if pid == 4 {
        return ("System".to_string(), "NTOSKRNL".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return (format!("PID {}", pid), String::new());
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok != 0 && size > 0 {
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            let name = Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| full.clone());
            (name, full)
        } else {
            (format!("PID {}", pid), String::new())
        }
    }
}

#[cfg(not(windows))]
fn resolve_process(pid: u32) -> (String, String) {
    (format!("PID {}", pid), String::new())
}

const FEODO_BLOCKLIST_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";

const SUSPICIOUS_REMOTE_PORTS: &[u16] = &[4444, 1337, 5555, 6667, 31337, 12345];

const HIGH_ABUSE_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click", ".ru", ".cn",
];

fn shannon_entropy_str(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_dga_like_domain(domain: &str) -> bool {
    let lower = domain.trim().trim_end_matches('.').to_lowercase();
    if !HIGH_ABUSE_TLDS.iter().any(|tld| lower.ends_with(tld)) {
        return false;
    }
    for label in lower.split('.') {
        if label.len() >= 20 {
            let has_alpha = label.bytes().any(|b| b.is_ascii_alphabetic());
            let has_digit = label.bytes().any(|b| b.is_ascii_digit());
            if has_alpha && has_digit && shannon_entropy_str(label) > 3.8 {
                return true;
            }
        }
    }
    false
}

pub fn parse_dns_cache_output(output: &str, c2_ips: &HashSet<String>) -> Vec<DnsCacheEntry> {
    let mut entries: Vec<DnsCacheEntry> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut current_domain: Option<String> = None;
    let mut expecting_record_name = true;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() >= 4 && line.bytes().all(|b| b == b'-') {
            current_domain = None;
            expecting_record_name = true;
            continue;
        }

        let Some((left, right)) = line.split_once(':') else {
            continue;
        };

        // ipconfig /displaydns key-value lines use dotted leaders like ". . . ." or ". . ."
        if !left.contains(". .") {
            continue;
        }

        let val = right.trim();
        if val.is_empty() {
            continue;
        }

        if val.parse::<Ipv4Addr>().is_ok() {
            if let Some(ref domain) = current_domain {
                let ip = val.to_string();
                let key = (domain.clone(), ip.clone());
                if seen.insert(key) {
                    let is_c2 = c2_ips.contains(&ip);
                    let is_dga = is_dga_like_domain(domain);
                    let (suspicious, reason) = match (is_c2, is_dga) {
                        (true, true) => (
                            true,
                            Some(
                                "C2 IP adresine çözümlendi (Feodo) + Şüpheli / DGA benzeri alan adı"
                                    .to_string(),
                            ),
                        ),
                        (true, false) => (
                            true,
                            Some("C2 IP adresine çözümlendi (Feodo)".to_string()),
                        ),
                        (false, true) => (
                            true,
                            Some("Şüpheli / DGA benzeri alan adı".to_string()),
                        ),
                        (false, false) => (false, None),
                    };

                    entries.push(DnsCacheEntry {
                        domain: domain.clone(),
                        ip,
                        suspicious,
                        reason,
                    });
                }
            }
            continue;
        }

        let key_lower = left.to_lowercase();
        let is_non_name_record = key_lower.contains("cname")
            || key_lower.contains("ptr")
            || key_lower.contains("soa")
            || key_lower.contains("srv")
            || key_lower.contains("mx")
            || key_lower.contains("txt")
            || key_lower.contains("aaaa");

        let looks_like_domain = val.contains('.')
            && !val.contains(' ')
            && !val.contains(':')
            && !val.contains('/')
            && !val.contains('\\');

        let is_explicit_name_key = key_lower.contains("record name")
            || key_lower.contains("kayıt adı")
            || key_lower.contains("kayit adi")
            || (key_lower.contains("kay") && key_lower.contains("ad"));

        if !is_non_name_record && looks_like_domain && (is_explicit_name_key || expecting_record_name)
        {
            current_domain = Some(val.trim_end_matches('.').to_lowercase());
            expecting_record_name = false;
        }
    }

    entries.sort_by(|a, b| {
        b.suspicious
            .cmp(&a.suspicious)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    entries.truncate(120);
    entries
}

pub fn flush_dns_cache() -> Result<(), String> {
    let mut cmd = Command::new("ipconfig");
    cmd.arg("/flushdns");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

    let out = cmd
        .output()
        .map_err(|e| format!("ipconfig /flushdns çalıştırılamadı: {}", e))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let msg = format!("{}{}", stderr, stdout).trim().to_string();
        if msg.is_empty() {
            Err("DNS önbelleği temizlenemedi.".to_string())
        } else {
            Err(format!("DNS önbelleği temizlenemedi: {}", msg))
        }
    }
}

fn parse_addr_port(addr: &str) -> (String, Option<u16>) {
    let trimmed = addr.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            let ip = trimmed[1..end].to_string();
            let port = trimmed[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (ip, port);
        }
    }
    if let Some((ip, port_str)) = trimmed.rsplit_once(':') {
        return (ip.to_string(), port_str.parse::<u16>().ok());
    }
    (trimmed.to_string(), None)
}

fn is_loopback_or_unspecified_ip(ip: &str) -> bool {
    let trimmed = ip.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    if let Ok(parsed) = trimmed.parse::<std::net::IpAddr>() {
        return parsed.is_loopback() || parsed.is_unspecified();
    }
    trimmed == "127.0.0.1" || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "::1"
}

pub fn extract_suspicious_ips(connections: &[NetworkConnection]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut ips: Vec<String> = Vec::new();
    for conn in connections {
        if !conn.is_suspicious {
            continue;
        }
        let (remote_ip, _) = parse_addr_port(&conn.remote_addr);
        if is_loopback_or_unspecified_ip(&remote_ip) {
            continue;
        }
        if seen.insert(remote_ip.clone()) {
            ips.push(remote_ip);
        }
    }
    ips
}

pub struct FirewallManager {
    rules_path: PathBuf,
    c2_ips_path: PathBuf,
    c2_ips: Mutex<HashSet<String>>,
}

impl FirewallManager {
    pub fn new(data_dir: &Path) -> Self {
        let _ = fs::create_dir_all(data_dir);
        let c2_ips_path = data_dir.join("c2_ips.json");
        let loaded_ips: HashSet<String> = if c2_ips_path.exists() {
            fs::read_to_string(&c2_ips_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                .map(|v| v.into_iter().collect())
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        Self {
            rules_path: data_dir.join("firewall_rules.json"),
            c2_ips_path,
            c2_ips: Mutex::new(loaded_ips),
        }
    }

    pub fn c2_ip_count(&self) -> usize {
        self.c2_ips.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn update_c2_blocklist(&self) -> Result<(usize, usize), String> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(15))
            .build();

        let resp = agent
            .get(FEODO_BLOCKLIST_URL)
            .call()
            .map_err(|e| format!("Feodo Tracker C2 listesi indirilemedi: {}", e))?;

        let body = resp
            .into_string()
            .map_err(|e| format!("Feodo Tracker yanıtı okunamadı: {}", e))?;

        let mut fresh_ips: HashSet<String> = HashSet::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.parse::<Ipv4Addr>().is_ok() {
                fresh_ips.insert(trimmed.to_string());
            }
        }

        if fresh_ips.is_empty() {
            return Err("Feodo Tracker listesinde geçerli IPv4 adresi bulunamadı.".to_string());
        }

        let loaded_count = fresh_ips.len();
        let mut sorted: Vec<String> = fresh_ips.iter().cloned().collect();
        sorted.sort();
        let json = serde_json::to_string_pretty(&sorted).map_err(|e| e.to_string())?;
        fs::write(&self.c2_ips_path, json)
            .map_err(|e| format!("C2 IP listesi kaydedilemedi: {}", e))?;

        let total = if let Ok(mut guard) = self.c2_ips.lock() {
            *guard = fresh_ips;
            guard.len()
        } else {
            loaded_count
        };

        Ok((loaded_count, total))
    }

    pub fn list_rules(&self) -> Vec<FirewallRule> {
        if !self.rules_path.exists() {
            return Vec::new();
        }
        fs::read_to_string(&self.rules_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<FirewallRule>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_rules(&self, rules: &[FirewallRule]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(rules).map_err(|e| e.to_string())?;
        fs::write(&self.rules_path, json).map_err(|e| e.to_string())
    }

    pub fn get_active_connections(&self) -> Vec<NetworkConnection> {
        let mut cmd = Command::new("netstat");
        cmd.arg("-ano");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

        let output = match cmd.output() {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        let text = String::from_utf8_lossy(&output.stdout);
        let mut pid_cache: HashMap<u32, (String, String)> = HashMap::new();
        let mut connections = Vec::new();
        let c2_snapshot: HashSet<String> = self
            .c2_ips
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let proto = parts[0];
            if proto != "TCP" && proto != "UDP" {
                continue;
            }

            let (local_addr, remote_addr, state, pid_str) = if proto == "TCP" && parts.len() >= 5 {
                (parts[1], parts[2], parts[3], parts[4])
            } else if proto == "UDP" && parts.len() >= 4 {
                (parts[1], parts[2], "UDP", parts[3])
            } else {
                continue;
            };

            let pid: u32 = match pid_str.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            // Prioritize active/established/listening connections, skip localhost self-noise if needed
            let (process_name, process_path) = pid_cache
                .entry(pid)
                .or_insert_with(|| resolve_process(pid))
                .clone();

            let (remote_ip, remote_port) = parse_addr_port(remote_addr);
            let is_loopback_or_any = remote_ip.is_empty()
                || remote_ip == "127.0.0.1"
                || remote_ip == "0.0.0.0"
                || remote_ip == "::"
                || remote_ip == "::1"
                || remote_ip == "*";

            let (is_suspicious, threat_tag) = if !is_loopback_or_any && c2_snapshot.contains(&remote_ip)
            {
                (
                    true,
                    Some("Bilinen Botnet C2 IP (Feodo Tracker)".to_string()),
                )
            } else if (state == "ESTABLISHED" || state == "SYN_SENT")
                && !is_loopback_or_any
                && remote_port
                    .map(|p| SUSPICIOUS_REMOTE_PORTS.contains(&p))
                    .unwrap_or(false)
            {
                (
                    true,
                    Some(format!(
                        "Şüpheli Uzak Port ({})",
                        remote_port.unwrap_or(0)
                    )),
                )
            } else {
                (false, None)
            };

            connections.push(NetworkConnection {
                protocol: proto.to_string(),
                local_addr: local_addr.to_string(),
                remote_addr: remote_addr.to_string(),
                state: state.to_string(),
                pid,
                process_name,
                process_path,
                is_suspicious,
                threat_tag,
            });
        }

        // Put suspicious connections first, then ESTABLISHED connections for better visibility
        connections.sort_by(|a, b| {
            b.is_suspicious.cmp(&a.is_suspicious).then_with(|| {
                let score = |s: &str| match s {
                    "ESTABLISHED" => 0,
                    "SYN_SENT" | "CLOSE_WAIT" => 1,
                    "LISTENING" => 2,
                    _ => 3,
                };
                score(&a.state).cmp(&score(&b.state))
            })
        });

        connections.truncate(120);
        connections
    }

    pub fn overview(&self) -> FirewallOverview {
        FirewallOverview {
            is_admin: is_elevated_admin(),
            rules: self.list_rules(),
            connections: self.get_active_connections(),
            c2_ip_count: self.c2_ip_count(),
        }
    }

    pub fn add_block_rule(
        &self,
        target_type: String,
        target: String,
        direction: String,
    ) -> Result<FirewallRule, String> {
        let target = target.trim().to_string();
        if target.is_empty() {
            return Err("Engellenecek hedef boş olamaz.".to_string());
        }

        if !is_elevated_admin() {
            return Err(
                "Windows Güvenlik Duvarı kuralı eklemek için AegisAV'yi 'Yönetici olarak çalıştır' ile açmalısın."
                    .to_string(),
            );
        }

        let id = Uuid::new_v4().to_string()[..8].to_string();
        let rule_name = format!("AegisAV_Block_{}_{}", target_type, id);

        let dirs_to_apply: Vec<&str> = match direction.as_str() {
            "in" => vec!["in"],
            "out" => vec!["out"],
            _ => vec!["in", "out"],
        };

        for dir in &dirs_to_apply {
            let full_name = format!("{}_{}", rule_name, dir);
            let mut args = vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                format!("name={}", full_name),
                format!("dir={}", dir),
                "action=block".to_string(),
                "enable=yes".to_string(),
            ];

            match target_type.as_str() {
                "app" => {
                    if !Path::new(&target).exists() {
                        return Err(format!("Uygulama yolu bulunamadı: {}", target));
                    }
                    args.push(format!("program={}", target));
                }
                "ip" => {
                    args.push(format!("remoteip={}", target));
                }
                "port" => {
                    if target.parse::<u16>().is_err() {
                        return Err("Geçersiz port numarası (1-65535 arası olmalı).".to_string());
                    }
                    args.push("protocol=TCP".to_string());
                    if *dir == "in" {
                        args.push(format!("localport={}", target));
                    } else {
                        args.push(format!("remoteport={}", target));
                    }
                }
                _ => return Err("Geçersiz kural tipi (app, ip veya port olmalı).".to_string()),
            }

            let mut cmd = Command::new("netsh");
            cmd.args(&args);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

            let out = cmd
                .output()
                .map_err(|e| format!("netsh çalıştırılamadı: {}", e))?;
            if !out.status.success() {
                let err_msg = String::from_utf8_lossy(&out.stderr).to_string()
                    + &String::from_utf8_lossy(&out.stdout);
                return Err(format!("Güvenlik duvarı kuralı eklenemedi: {}", err_msg.trim()));
            }
        }

        let rule = FirewallRule {
            id,
            rule_name,
            target_type,
            target,
            direction,
            created_at: Utc::now(),
        };

        let mut rules = self.list_rules();
        rules.insert(0, rule.clone());
        self.save_rules(&rules)?;
        Ok(rule)
    }

    pub fn remove_rule(&self, id: &str) -> Result<(), String> {
        if !is_elevated_admin() {
            return Err(
                "Güvenlik duvarı kuralı silmek için AegisAV'yi 'Yönetici olarak çalıştır' ile açmalısın."
                    .to_string(),
            );
        }

        let mut rules = self.list_rules();
        let pos = rules
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| format!("Kural bulunamadı: {}", id))?;
        let rule = rules.remove(pos);

        for dir in ["in", "out"] {
            let full_name = format!("{}_{}", rule.rule_name, dir);
            let mut cmd = Command::new("netsh");
            cmd.args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", full_name),
            ]);
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
            let _ = cmd.output();
        }

        self.save_rules(&rules)?;
        Ok(())
    }

    pub fn export_rules_json(&self, out_path: &Path) -> Result<usize, String> {
        let rules = self.list_rules();
        let json = serde_json::to_string_pretty(&rules)
            .map_err(|e| format!("Kurallar JSON formatına dönüştürülemedi: {}", e))?;
        fs::write(out_path, json)
            .map_err(|e| format!("Kurallar dosyaya yazılamadı: {}", e))?;
        Ok(rules.len())
    }

    pub fn import_rules_json(&self, in_path: &Path) -> Result<(usize, usize), String> {
        let content = fs::read_to_string(in_path)
            .map_err(|e| format!("Kural dosyası okunamadı: {}", e))?;
        let incoming: Vec<FirewallRule> = serde_json::from_str(&content)
            .map_err(|e| format!("Geçersiz JSON kural dosyası: {}", e))?;

        let mut existing_keys: HashSet<(String, String, String)> = self
            .list_rules()
            .into_iter()
            .map(|r| {
                (
                    r.target_type.trim().to_lowercase(),
                    r.target.trim().to_lowercase(),
                    r.direction.trim().to_lowercase(),
                )
            })
            .collect();

        let mut imported = 0usize;
        let mut skipped = 0usize;

        for rule in incoming {
            let key = (
                rule.target_type.trim().to_lowercase(),
                rule.target.trim().to_lowercase(),
                rule.direction.trim().to_lowercase(),
            );
            if existing_keys.contains(&key) {
                skipped += 1;
                continue;
            }
            self.add_block_rule(rule.target_type, rule.target, rule.direction)?;
            existing_keys.insert(key);
            imported += 1;
        }

        Ok((imported, skipped))
    }

    pub fn block_all_suspicious_connections(&self) -> Result<usize, String> {
        let conns = self.get_active_connections();
        let suspicious_ips = extract_suspicious_ips(&conns);
        if suspicious_ips.is_empty() {
            return Ok(0);
        }

        let already_blocked: HashSet<String> = self
            .list_rules()
            .into_iter()
            .filter(|r| r.target_type.eq_ignore_ascii_case("ip"))
            .map(|r| r.target.trim().to_lowercase())
            .collect();

        let mut blocked = 0usize;
        for ip in suspicious_ips {
            if already_blocked.contains(&ip.to_lowercase()) {
                continue;
            }
            self.add_block_rule("ip".to_string(), ip, "both".to_string())?;
            blocked += 1;
        }

        Ok(blocked)
    }

    pub fn inspect_dns_cache(&self) -> Vec<DnsCacheEntry> {
        let mut cmd = Command::new("ipconfig");
        cmd.arg("/displaydns");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

        let output = match cmd.output() {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        let text = String::from_utf8_lossy(&output.stdout);
        let c2_snapshot: HashSet<String> = self
            .c2_ips
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        parse_dns_cache_output(&text, &c2_snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dns_cache_english_with_c2_and_dga() {
        let sample = r#"
Windows IP Configuration

    example.com
    ----------------------------------------
    Record Name . . . . . : example.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 254
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 93.184.216.34


    example.com
    ----------------------------------------
    Record Name . . . . . : example.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 250
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 93.184.216.34


    bad-c2.example.org
    ----------------------------------------
    Record Name . . . . . : bad-c2.example.org
    Record Type . . . . . : 1
    Time To Live  . . . . : 60
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 185.220.101.42


    x7k9m2p4q8w1z5v3n6b0r2t4.xyz
    ----------------------------------------
    Record Name . . . . . : x7k9m2p4q8w1z5v3n6b0r2t4.xyz
    Record Type . . . . . : 1
    Time To Live  . . . . : 30
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 45.77.12.34
"#;

        let mut c2 = HashSet::new();
        c2.insert("185.220.101.42".to_string());

        let entries = parse_dns_cache_output(sample, &c2);
        assert_eq!(entries.len(), 3, "duplicates should be removed");
        assert!(entries[0].suspicious);
        assert!(entries[1].suspicious);
        assert!(!entries[2].suspicious);

        let c2_entry = entries
            .iter()
            .find(|e| e.domain == "bad-c2.example.org")
            .unwrap();
        assert_eq!(c2_entry.ip, "185.220.101.42");
        assert_eq!(
            c2_entry.reason.as_deref(),
            Some("C2 IP adresine çözümlendi (Feodo)")
        );

        let dga_entry = entries
            .iter()
            .find(|e| e.domain == "x7k9m2p4q8w1z5v3n6b0r2t4.xyz")
            .unwrap();
        assert!(dga_entry.suspicious);
        assert_eq!(
            dga_entry.reason.as_deref(),
            Some("Şüpheli / DGA benzeri alan adı")
        );

        let clean_entry = entries.iter().find(|e| e.domain == "example.com").unwrap();
        assert!(!clean_entry.suspicious);
        assert_eq!(clean_entry.reason, None);
    }

    #[test]
    fn parse_dns_cache_turkish_locale_and_dga_flagging() {
        let sample = r#"
Windows IP Yapılandırması

    microsoft.com
    ----------------------------------------
    Kayıt Adı . . . . . . : microsoft.com
    Kayıt Türü  . . . . . : 1
    Yaşam Süresi  . . . . : 180
    Veri Uzunluğu . . . . : 4
    Bölüm . . . . . . . . : Yanıt
    A (Ana Bilgisayar) Kaydı . . . : 20.70.246.20


    q9w8e7r6t5y4u3i2o1p0a2s4.tk
    ----------------------------------------
    Kayıt Adı . . . . . . : q9w8e7r6t5y4u3i2o1p0a2s4.tk
    Kayıt Türü  . . . . . : 1
    Yaşam Süresi  . . . . : 45
    Veri Uzunluğu . . . . : 4
    Bölüm . . . . . . . . : Yanıt
    A (Ana Bilgisayar) Kaydı . . . : 198.51.100.77
"#;

        let mut c2 = HashSet::new();
        c2.insert("203.0.113.99".to_string());

        let entries = parse_dns_cache_output(sample, &c2);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].suspicious);
        assert_eq!(entries[0].domain, "q9w8e7r6t5y4u3i2o1p0a2s4.tk");
        assert_eq!(entries[0].ip, "198.51.100.77");
        assert_eq!(
            entries[0].reason.as_deref(),
            Some("Şüpheli / DGA benzeri alan adı")
        );

        assert!(!entries[1].suspicious);
        assert_eq!(entries[1].domain, "microsoft.com");
        assert_eq!(entries[1].ip, "20.70.246.20");
    }

    #[test]
    fn export_rules_json_roundtrip_and_duplicate_skip() {
        let tmp_dir = std::env::temp_dir().join(format!("aegis_fw_test_{}", Uuid::new_v4()));
        let mgr = FirewallManager::new(&tmp_dir);

        let sample_rules = vec![
            FirewallRule {
                id: "11111111".to_string(),
                rule_name: "AegisAV_Block_ip_11111111".to_string(),
                target_type: "ip".to_string(),
                target: "185.220.101.42".to_string(),
                direction: "both".to_string(),
                created_at: Utc::now(),
            },
            FirewallRule {
                id: "22222222".to_string(),
                rule_name: "AegisAV_Block_port_22222222".to_string(),
                target_type: "port".to_string(),
                target: "4444".to_string(),
                direction: "out".to_string(),
                created_at: Utc::now(),
            },
        ];
        mgr.save_rules(&sample_rules).unwrap();

        let export_path = tmp_dir.join("exported_rules.json");
        let exported_count = mgr.export_rules_json(&export_path).unwrap();
        assert_eq!(exported_count, 2);

        let raw = fs::read_to_string(&export_path).unwrap();
        let parsed: Vec<FirewallRule> = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].target, "185.220.101.42");
        assert_eq!(parsed[1].target, "4444");

        // Importing the same exported rules back should skip all existing duplicates
        let (imported, skipped) = mgr.import_rules_json(&export_path).unwrap();
        assert_eq!(imported, 0);
        assert_eq!(skipped, 2);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn extract_suspicious_ips_filters_loopback_and_deduplicates() {
        let make_conn = |remote: &str, suspicious: bool| NetworkConnection {
            protocol: "TCP".to_string(),
            local_addr: "192.168.1.10:50000".to_string(),
            remote_addr: remote.to_string(),
            state: "ESTABLISHED".to_string(),
            pid: 1234,
            process_name: "test.exe".to_string(),
            process_path: String::new(),
            is_suspicious: suspicious,
            threat_tag: if suspicious {
                Some("C2".to_string())
            } else {
                None
            },
        };

        let conns = vec![
            make_conn("185.220.101.42:4444", true),
            make_conn("185.220.101.42:8080", true),
            make_conn("127.0.0.1:4444", true),
            make_conn("[::1]:4444", true),
            make_conn("0.0.0.0:0", true),
            make_conn("93.184.216.34:443", false),
            make_conn("45.77.12.34:1337", true),
        ];

        let ips = extract_suspicious_ips(&conns);
        assert_eq!(
            ips,
            vec!["185.220.101.42".to_string(), "45.77.12.34".to_string()]
        );
    }
}
