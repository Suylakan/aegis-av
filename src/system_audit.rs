use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::{ThreatLevel, WatcherEvent};
use crate::notify_win;
use crate::quarantine::QuarantineVault;
use crate::scanner::Scanner;
use crate::settings::AppSettings;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x08000000;
#[cfg(windows)]
const DRIVE_REMOVABLE: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCheck {
    pub name: String,
    pub passed: bool,
    pub points: u32,
    pub max_points: u32,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemAuditReport {
    pub score: u32,
    pub checks: Vec<AuditCheck>,
    pub suspicious_hosts: Vec<String>,
    pub removable_drives: Vec<String>,
    pub audited_at: DateTime<Utc>,
}

/// Scans A:\..Z:\ using Win32 GetDriveTypeW and returns mounted removable (USB) drives.
pub fn detect_removable_drives() -> Vec<String> {
    let mut drives = Vec::new();
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let mut wide: Vec<u16> = root.encode_utf16().collect();
            wide.push(0);
            let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dtype == DRIVE_REMOVABLE && Path::new(&root).exists() {
                drives.push(root);
            }
        }
    }
    drives
}

/// Returns newly mounted removable drive letters present in `current` but not in `previous`.
pub fn diff_new_drives(previous: &HashSet<String>, current: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    current
        .iter()
        .filter(|d| !previous.contains(d.as_str()) && seen.insert(d.as_str()))
        .cloned()
        .collect()
}

/// Spawns a lightweight background thread polling for newly plugged-in removable (USB) drives
/// every 3 seconds, optionally notifying the user and running an automatic scan.
pub fn start_usb_monitor(
    scanner: Arc<Mutex<Scanner>>,
    vault: Arc<Mutex<QuarantineVault>>,
    events: Arc<Mutex<Vec<WatcherEvent>>>,
    total_scans: Arc<Mutex<u64>>,
    threats_detected: Arc<Mutex<u64>>,
    settings: Arc<Mutex<AppSettings>>,
) {
    std::thread::spawn(move || {
        let mut previous: HashSet<String> = detect_removable_drives().into_iter().collect();

        loop {
            std::thread::sleep(Duration::from_secs(3));
            let current = detect_removable_drives();
            let newly_mounted = diff_new_drives(&previous, &current);
            previous = current.into_iter().collect();

            for drive in newly_mounted {
                let (auto_scan_usb, desktop_notifications, auto_quarantine) = settings
                    .lock()
                    .map(|s| (s.auto_scan_usb, s.desktop_notifications, s.auto_quarantine))
                    .unwrap_or((true, true, false));

                if desktop_notifications {
                    notify_win::send_threat_notification(
                        "AegisAV USB Koruması",
                        &format!("Yeni çıkarılabilir disk algılandı: {}", drive),
                    );
                }

                if !auto_scan_usb {
                    continue;
                }

                let scan_res = scanner
                    .lock()
                    .ok()
                    .and_then(|sc| sc.scan_path(Path::new(&drive)).ok());

                if let Some(reports) = scan_res {
                    let scanned_count = reports.len() as u64;
                    if let Ok(mut n) = total_scans.lock() {
                        *n += scanned_count;
                    }

                    let mut threat_count = 0u64;
                    let mut quarantined_count = 0u64;
                    let mut max_score = 0u32;
                    let mut worst_verdict = ThreatLevel::Clean;

                    for rep in &reports {
                        if rep.verdict != ThreatLevel::Clean {
                            threat_count += 1;
                            if rep.score > max_score {
                                max_score = rep.score;
                            }
                            if rep.verdict == ThreatLevel::Malicious {
                                worst_verdict = ThreatLevel::Malicious;
                            } else if worst_verdict == ThreatLevel::Clean {
                                worst_verdict = ThreatLevel::Suspicious;
                            }

                            if auto_quarantine && rep.verdict == ThreatLevel::Malicious {
                                if let Ok(v) = vault.lock() {
                                    let reason = rep
                                        .findings
                                        .first()
                                        .map(|f| f.description.clone())
                                        .unwrap_or_else(|| {
                                            format!("USB otomatik tarama tespiti ({})", drive)
                                        });
                                    if v.quarantine_file(
                                        Path::new(&rep.file_path),
                                        reason,
                                        rep.verdict.clone(),
                                    )
                                    .is_ok()
                                    {
                                        quarantined_count += 1;
                                    }
                                }
                            }
                        }
                    }

                    if threat_count > 0 {
                        if let Ok(mut t) = threats_detected.lock() {
                            *t += threat_count;
                        }
                    }

                    let action = if threat_count == 0 {
                        format!(
                            "USB Otomatik Tarama: {} dosya tarandı, temiz",
                            scanned_count
                        )
                    } else if quarantined_count > 0 {
                        format!(
                            "USB Otomatik Tarama: {} tehdit bulundu ({} karantinaya alındı)",
                            threat_count, quarantined_count
                        )
                    } else {
                        format!(
                            "USB Otomatik Tarama: {} tehdit bulundu ({} dosya tarandı)",
                            threat_count, scanned_count
                        )
                    };

                    if let Ok(mut evs) = events.lock() {
                        evs.insert(
                            0,
                            WatcherEvent {
                                timestamp: Utc::now(),
                                file_path: drive.clone(),
                                verdict: worst_verdict,
                                score: max_score,
                                action,
                            },
                        );
                        if evs.len() > 100 {
                            evs.truncate(100);
                        }
                    }

                    if threat_count > 0 && desktop_notifications {
                        let msg = if quarantined_count > 0 {
                            format!(
                                "{} sürücüsünde {} tehdit bulundu ({} karantinaya alındı)!",
                                drive, threat_count, quarantined_count
                            )
                        } else {
                            format!(
                                "{} sürücüsünde {} tehdit tespit edildi!",
                                drive, threat_count
                            )
                        };
                        notify_win::send_threat_notification("AegisAV USB Tehdit Uyarısı", &msg);
                    }
                }
            }
        }
    });
}

fn is_private_lan_ip(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>()
        .map(|v4| v4.is_private())
        .unwrap_or(false)
}

fn is_allowed_local_domain(dom_lower: &str) -> bool {
    matches!(
        dom_lower,
        "host.docker.internal" | "gateway.docker.internal" | "kubernetes.docker.internal"
    ) || dom_lower.ends_with(".local")
}

const SENSITIVE_HOSTS_DOMAINS: &[&str] = &[
    "microsoft",
    "windowsupdate",
    "defender",
    "virustotal",
    "kaspersky",
    "bitdefender",
    "malwarebytes",
    "github",
    "google",
    "bank",
];

fn parse_hosts_content(content: &str) -> Vec<String> {
    let mut suspicious = Vec::new();

    for raw_line in content.lines() {
        let line = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        }
        .trim();

        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let ip = match parts.next() {
            Some(ip) => ip,
            None => continue,
        };

        let is_local_ip = matches!(ip, "127.0.0.1" | "0.0.0.0" | "::1");
        let is_private_lan = is_private_lan_ip(ip);

        for domain in parts {
            let dom_lower = domain.to_lowercase();
            if matches!(
                dom_lower.as_str(),
                "localhost" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"
            ) {
                continue;
            }

            let hits_sensitive = SENSITIVE_HOSTS_DOMAINS
                .iter()
                .any(|kw| dom_lower.contains(kw));
            if hits_sensitive {
                suspicious.push(format!(
                    "{} -> {} (Kritik güvenlik/güncelleme alanı yönlendirmesi)",
                    domain, ip
                ));
            } else if is_local_ip || (is_private_lan && is_allowed_local_domain(&dom_lower)) {
                continue;
            } else {
                suspicious.push(format!(
                    "{} -> {} (Harici IP'ye yönlendirme)",
                    domain, ip
                ));
            }
        }
    }

    suspicious
}

fn check_hosts_file() -> (AuditCheck, Vec<String>) {
    const MAX_PTS: u32 = 20;
    const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";

    let content = match fs::read_to_string(HOSTS_PATH) {
        Ok(c) => c,
        Err(e) => {
            return (
                AuditCheck {
                    name: "Hosts Dosyası Bütünlüğü".to_string(),
                    passed: false,
                    points: 0,
                    max_points: MAX_PTS,
                    details: format!("Hosts dosyası okunamadı ({}): {}", HOSTS_PATH, e),
                },
                Vec::new(),
            );
        }
    };

    let suspicious = parse_hosts_content(&content);

    if suspicious.is_empty() {
        (
            AuditCheck {
                name: "Hosts Dosyası Bütünlüğü".to_string(),
                passed: true,
                points: MAX_PTS,
                max_points: MAX_PTS,
                details: "Hosts dosyası temiz — şüpheli alan adı veya harici IP yönlendirmesi yok."
                    .to_string(),
            },
            suspicious,
        )
    } else {
        let preview = suspicious
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ");
        (
            AuditCheck {
                name: "Hosts Dosyası Bütünlüğü".to_string(),
                passed: false,
                points: 0,
                max_points: MAX_PTS,
                details: format!(
                    "{} şüpheli hosts kaydı tespit edildi: {}",
                    suspicious.len(),
                    preview
                ),
            },
            suspicious,
        )
    }
}

fn check_windows_uac() -> AuditCheck {
    const MAX_PTS: u32 = 20;

    #[cfg(windows)]
    {
        let out = Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "/v",
                "EnableLUA",
            ])
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .output();

        match out {
            Ok(o) if o.status.success() => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let enabled = stdout.lines().any(|line| {
                    let lower = line.to_lowercase();
                    lower.contains("enablelua")
                        && (lower.contains("0x1")
                            || lower
                                .split_whitespace()
                                .last()
                                .map(|v| v == "1" || v == "0x1")
                                .unwrap_or(false))
                });
                if enabled {
                    AuditCheck {
                        name: "Windows UAC Durumu".to_string(),
                        passed: true,
                        points: MAX_PTS,
                        max_points: MAX_PTS,
                        details: "Kullanıcı Hesabı Denetimi (UAC) etkin (EnableLUA = 0x1)."
                            .to_string(),
                    }
                } else {
                    AuditCheck {
                        name: "Windows UAC Durumu".to_string(),
                        passed: false,
                        points: 0,
                        max_points: MAX_PTS,
                        details: "UAC devre dışı (EnableLUA = 0x0) — yetkisiz yönetici erişimi riski!"
                            .to_string(),
                    }
                }
            }
            Ok(o) => AuditCheck {
                name: "Windows UAC Durumu".to_string(),
                passed: false,
                points: 0,
                max_points: MAX_PTS,
                details: format!("UAC kayıt defteri sorgusu başarısız (kod: {:?}).", o.status.code()),
            },
            Err(e) => AuditCheck {
                name: "Windows UAC Durumu".to_string(),
                passed: false,
                points: 0,
                max_points: MAX_PTS,
                details: format!("reg.exe çalıştırılamadı: {}", e),
            },
        }
    }

    #[cfg(not(windows))]
    {
        AuditCheck {
            name: "Windows UAC Durumu".to_string(),
            passed: false,
            points: 0,
            max_points: MAX_PTS,
            details: "Yalnızca Windows sistemlerde desteklenir.".to_string(),
        }
    }
}

fn check_windows_firewall() -> AuditCheck {
    const MAX_PTS: u32 = 20;

    #[cfg(windows)]
    {
        let out = Command::new("netsh")
            .args(["advfirewall", "show", "allprofiles", "state"])
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .output();

        match out {
            Ok(o) if o.status.success() => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let mut total_profiles = 0u32;
                let mut active_profiles = 0u32;

                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut parts = trimmed.split_whitespace();
                    let key = match parts.next() {
                        Some(k) => k.to_lowercase(),
                        None => continue,
                    };
                    let val = match parts.next() {
                        Some(v) => v.to_lowercase(),
                        None => continue,
                    };

                    if key == "state" || key == "durum" {
                        total_profiles += 1;
                        // English: "on", Turkish: "açık" / "acik" (CP857 lossy may produce "a\u{fffd}\u{fffd}k")
                        let is_on = val == "on"
                            || val.starts_with("a\u{00e7}")
                            || val.starts_with("ac")
                            || (val.starts_with('a') && val.ends_with('k'));
                        if is_on {
                            active_profiles += 1;
                        }
                    }
                }

                if total_profiles == 0 {
                    AuditCheck {
                        name: "Windows Güvenlik Duvarı Profilleri".to_string(),
                        passed: false,
                        points: 0,
                        max_points: MAX_PTS,
                        details: "Güvenlik duvarı profil durumu ayrıştırılamadı.".to_string(),
                    }
                } else if active_profiles == total_profiles {
                    AuditCheck {
                        name: "Windows Güvenlik Duvarı Profilleri".to_string(),
                        passed: true,
                        points: MAX_PTS,
                        max_points: MAX_PTS,
                        details: format!(
                            "Tüm güvenlik duvarı profilleri aktif ({}/{}).",
                            active_profiles, total_profiles
                        ),
                    }
                } else {
                    let pts = (active_profiles * MAX_PTS) / total_profiles;
                    AuditCheck {
                        name: "Windows Güvenlik Duvarı Profilleri".to_string(),
                        passed: false,
                        points: pts,
                        max_points: MAX_PTS,
                        details: format!(
                            "{}/{} profil aktif — tüm profilleri etkinleştirmeniz önerilir.",
                            active_profiles, total_profiles
                        ),
                    }
                }
            }
            Ok(o) => AuditCheck {
                name: "Windows Güvenlik Duvarı Profilleri".to_string(),
                passed: false,
                points: 0,
                max_points: MAX_PTS,
                details: format!("netsh komutu başarısız (kod: {:?}).", o.status.code()),
            },
            Err(e) => AuditCheck {
                name: "Windows Güvenlik Duvarı Profilleri".to_string(),
                passed: false,
                points: 0,
                max_points: MAX_PTS,
                details: format!("netsh çalıştırılamadı: {}", e),
            },
        }
    }

    #[cfg(not(windows))]
    {
        AuditCheck {
            name: "Windows Güvenlik Duvarı Profilleri".to_string(),
            passed: false,
            points: 0,
            max_points: MAX_PTS,
            details: "Yalnızca Windows sistemlerde desteklenir.".to_string(),
        }
    }
}

pub fn run_system_audit(
    yara_count: usize,
    watcher_running: bool,
    canary_running: bool,
) -> SystemAuditReport {
    let mut checks = Vec::with_capacity(6);

    // 1. Hosts file integrity (20 pts)
    let (hosts_check, suspicious_hosts) = check_hosts_file();
    checks.push(hosts_check);

    // 2. Windows UAC state (20 pts)
    checks.push(check_windows_uac());

    // 3. Windows Firewall profiles (20 pts)
    checks.push(check_windows_firewall());

    // 4. YARA Forge Core engine (20 pts)
    let yara_passed = yara_count > 0;
    checks.push(AuditCheck {
        name: "YARA Forge Core Motoru".to_string(),
        passed: yara_passed,
        points: if yara_passed { 20 } else { 0 },
        max_points: 20,
        details: if yara_passed {
            format!("{} derlenmiş YARA-X kuralı yüklü ve aktif.", yara_count)
        } else {
            "YARA Forge Core kuralları yüklü değil — Genel Bakış'tan indirin.".to_string()
        },
    });

    // 5. AegisAV Real-Time Protection (15 pts)
    checks.push(AuditCheck {
        name: "AegisAV Canlı Koruma".to_string(),
        passed: watcher_running,
        points: if watcher_running { 15 } else { 0 },
        max_points: 15,
        details: if watcher_running {
            "Gerçek zamanlı dosya sistemi koruyucusu aktif.".to_string()
        } else {
            "Canlı koruma şu an kapalı — Canlı Koruma sekmesinden açın.".to_string()
        },
    });

    // 6. Ransomware Canary Shield (5 pts bonus)
    checks.push(AuditCheck {
        name: "Fidye Yazılımı Yem Kalkanı".to_string(),
        passed: canary_running,
        points: if canary_running { 5 } else { 0 },
        max_points: 5,
        details: if canary_running {
            "Ransomware yem dosyaları aktif olarak izleniyor (+5 bonus).".to_string()
        } else {
            "Yem kalkanı kapalı — Canlı Koruma sekmesinden etkinleştirebilirsiniz.".to_string()
        },
    });

    let score = checks.iter().map(|c| c.points).sum::<u32>().min(100);
    let removable_drives = detect_removable_drives();

    SystemAuditReport {
        score,
        checks,
        suspicious_hosts,
        removable_drives,
        audited_at: Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_docker_rfc1918_entries_are_not_flagged() {
        let hosts = "\
# Standard comments should be ignored: 1.2.3.4 microsoft.com
127.0.0.1 localhost
::1 ip6-localhost
10.40.0.162 host.docker.internal
10.40.0.162 gateway.docker.internal
192.168.1.50 kubernetes.docker.internal
172.16.0.10 printer.local
";
        let suspicious = parse_hosts_content(hosts);
        assert!(
            suspicious.is_empty(),
            "expected Docker/RFC1918 local entries to be clean, got: {:?}",
            suspicious
        );
    }

    #[test]
    fn hosts_external_and_security_domain_hijacks_are_flagged() {
        let hosts = "\
10.40.0.162 host.docker.internal
1.2.3.4 microsoft.com
127.0.0.1 windowsupdate.microsoft.com
8.8.8.8 example.org
";
        let suspicious = parse_hosts_content(hosts);
        assert_eq!(suspicious.len(), 3, "got: {:?}", suspicious);
        assert!(suspicious.iter().any(|s| s.contains("microsoft.com -> 1.2.3.4")));
        assert!(suspicious
            .iter()
            .any(|s| s.contains("windowsupdate.microsoft.com -> 127.0.0.1")));
        assert!(suspicious.iter().any(|s| s.contains("example.org -> 8.8.8.8")));
    }

    #[test]
    fn diff_new_drives_detects_only_newly_mounted_drives() {
        let previous: HashSet<String> = ["E:\\".to_string(), "F:\\".to_string()]
            .into_iter()
            .collect();
        // F:\ was removed, E:\ stayed, G:\ and H:\ were newly mounted
        let current = vec!["E:\\".to_string(), "G:\\".to_string(), "H:\\".to_string()];

        let added = diff_new_drives(&previous, &current);
        assert_eq!(added, vec!["G:\\".to_string(), "H:\\".to_string()]);
    }
}
