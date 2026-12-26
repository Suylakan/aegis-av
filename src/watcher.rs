use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use notify::{Config, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::models::{ThreatLevel, WatcherEvent};
use crate::notify_win;
use crate::quarantine::QuarantineVault;
use crate::scanner::Scanner;
use crate::settings::AppSettings;

pub struct RealtimeWatcher {
    watcher: Option<RecommendedWatcher>,
    pub watched_dirs: Vec<String>,
    pub running: bool,
}

impl RealtimeWatcher {
    pub fn new() -> Self {
        Self {
            watcher: None,
            watched_dirs: Vec::new(),
            running: false,
        }
    }

    pub fn start(
        &mut self,
        dirs: Vec<PathBuf>,
        scanner: Arc<Mutex<Scanner>>,
        vault: Arc<Mutex<QuarantineVault>>,
        events: Arc<Mutex<Vec<WatcherEvent>>>,
        auto_quarantine: Arc<Mutex<bool>>,
        total_scans: Arc<Mutex<u64>>,
        threats_detected: Arc<Mutex<u64>>,
        settings: Arc<Mutex<AppSettings>>,
    ) -> Result<(), String> {
        self.stop();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |res| {
                let _ = tx.send(res);
            },
            Config::default(),
        )
        .map_err(|e| format!("Dosya izleyici başlatılamadı: {}", e))?;

        let mut active_dirs = Vec::new();
        for dir in dirs {
            if dir.exists() && dir.is_dir() {
                if watcher.watch(&dir, RecursiveMode::Recursive).is_ok() {
                    active_dirs.push(dir.to_string_lossy().to_string());
                }
            }
        }

        if active_dirs.is_empty() {
            return Err("İzlenecek geçerli bir klasör bulunamadı.".to_string());
        }

        std::thread::spawn(move || {
            for res in rx {
                if let Ok(event) = res {
                    let is_relevant = matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_)
                    );
                    if !is_relevant {
                        continue;
                    }

                    for path in event.paths {
                        if !path.is_file() {
                            continue;
                        }
                        // Ignore our own encrypted vault files and Canary Shield decoys
                        if path.extension().and_then(|e| e.to_str()) == Some("aqvault") {
                            continue;
                        }
                        if path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("~aegis_canary_"))
                            .unwrap_or(false)
                        {
                            continue;
                        }

                        // Brief delay so writer finishes flushing the file
                        std::thread::sleep(Duration::from_millis(120));

                        let scan_result = {
                            if let Ok(sc) = scanner.lock() {
                                if sc.is_excluded(&path) {
                                    continue;
                                }
                                sc.scan_file(&path)
                            } else {
                                continue;
                            }
                        };

                        if let Ok(report) = scan_result {
                            if let Ok(mut n) = total_scans.lock() {
                                *n += 1;
                            }

                            let mut action = "Temiz".to_string();
                            if report.verdict != ThreatLevel::Clean {
                                if let Ok(mut t) = threats_detected.lock() {
                                    *t += 1;
                                }
                                let should_quarantine = auto_quarantine
                                    .lock()
                                    .map(|q| *q)
                                    .unwrap_or(false)
                                    && report.verdict == ThreatLevel::Malicious;

                                if should_quarantine {
                                    if let Ok(v) = vault.lock() {
                                        let reason = report
                                            .findings
                                            .first()
                                            .map(|f| f.description.clone())
                                            .unwrap_or_else(|| "Otomatik gerçek zamanlı tespit".to_string());
                                        match v.quarantine_file(&path, reason, report.verdict.clone()) {
                                            Ok(_) => action = "Otomatik Karantinaya Alındı".to_string(),
                                            Err(e) => action = format!("Karantina Hatası: {}", e),
                                        }
                                    }
                                } else {
                                    action = "Tehdit Uyarısı".to_string();
                                }

                                let notify_enabled = settings
                                    .lock()
                                    .map(|s| s.desktop_notifications)
                                    .unwrap_or(true);
                                if notify_enabled {
                                    let file_name = path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_else(|| report.file_path.clone());
                                    let level_label = match report.verdict {
                                        ThreatLevel::Malicious => "ZARARLI",
                                        ThreatLevel::Suspicious => "ŞÜPHELİ",
                                        ThreatLevel::Clean => "TEMİZ",
                                    };
                                    let msg = format!(
                                        "[{}] {} (Skor: {}/100) — {}",
                                        level_label, file_name, report.score, action
                                    );
                                    notify_win::send_threat_notification(
                                        "AegisAV Tehdit Uyarısı",
                                        &msg,
                                    );
                                }
                            }

                            if let Ok(mut evs) = events.lock() {
                                evs.insert(
                                    0,
                                    WatcherEvent {
                                        timestamp: Utc::now(),
                                        file_path: report.file_path,
                                        verdict: report.verdict,
                                        score: report.score,
                                        action,
                                    },
                                );
                                if evs.len() > 100 {
                                    evs.truncate(100);
                                }
                            }
                        }
                    }
                }
            }
        });

        self.watcher = Some(watcher);
        self.watched_dirs = active_dirs;
        self.running = true;
        Ok(())
    }

    pub fn stop(&mut self) {
        self.watcher = None;
        self.watched_dirs.clear();
        self.running = false;
    }
}
