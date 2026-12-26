use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use notify::{Config, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::models::{ThreatLevel, WatcherEvent};
use crate::notify_win;
use crate::settings::AppSettings;

const DECOY_DOC_NAME: &str = "~aegis_canary_fatura.docx";
const DECOY_TXT_NAME: &str = "~aegis_canary_yedek.txt";

const DECOY_CONTENT: &[u8] = b"AegisAV Ransomware Canary Shield decoy file. Do not modify or delete.\r\n";

#[cfg(windows)]
fn set_hidden_attribute(path: &Path, hidden: bool) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    };

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = if hidden {
        FILE_ATTRIBUTE_HIDDEN
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    unsafe {
        let _ = SetFileAttributesW(wide.as_ptr(), attrs);
    }
}

#[cfg(not(windows))]
fn set_hidden_attribute(_path: &Path, _hidden: bool) {}

fn normalize_path_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

pub struct CanaryShield {
    watcher: Option<RecommendedWatcher>,
    decoy_files: Vec<PathBuf>,
    armed: Arc<AtomicBool>,
    running: bool,
}

impl CanaryShield {
    pub fn new() -> Self {
        Self {
            watcher: None,
            decoy_files: Vec::new(),
            armed: Arc::new(AtomicBool::new(false)),
            running: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn decoy_paths(&self) -> Vec<String> {
        self.decoy_files
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect()
    }

    pub fn start(
        &mut self,
        events: Arc<Mutex<Vec<WatcherEvent>>>,
        threats_detected: Arc<Mutex<u64>>,
        settings: Arc<Mutex<AppSettings>>,
    ) -> Result<(), String> {
        self.stop();

        let mut targets: Vec<(PathBuf, PathBuf)> = Vec::new();
        if let Some(doc_dir) = dirs::document_dir() {
            if doc_dir.exists() && doc_dir.is_dir() {
                targets.push((doc_dir.clone(), doc_dir.join(DECOY_DOC_NAME)));
            }
        }
        if let Some(desk_dir) = dirs::desktop_dir() {
            if desk_dir.exists() && desk_dir.is_dir() {
                targets.push((desk_dir.clone(), desk_dir.join(DECOY_TXT_NAME)));
            }
        }

        if targets.is_empty() {
            return Err("Belgeler veya Masaüstü klasörü bulunamadı.".to_string());
        }

        let mut created_decoys: Vec<PathBuf> = Vec::new();
        let mut watch_dirs: Vec<PathBuf> = Vec::new();

        for (dir, decoy_path) in targets {
            // Clear hidden attribute first if a stale decoy exists so fs::write succeeds on Windows
            if decoy_path.exists() {
                set_hidden_attribute(&decoy_path, false);
            }
            if fs::write(&decoy_path, DECOY_CONTENT).is_ok() {
                set_hidden_attribute(&decoy_path, true);
                created_decoys.push(decoy_path);
                if !watch_dirs.contains(&dir) {
                    watch_dirs.push(dir);
                }
            }
        }

        if created_decoys.is_empty() {
            return Err("Gizli yem dosyaları oluşturulamadı (yazma izni yok).".to_string());
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |res| {
                let _ = tx.send(res);
            },
            Config::default(),
        )
        .map_err(|e| {
            for p in &created_decoys {
                set_hidden_attribute(p, false);
                let _ = fs::remove_file(p);
            }
            format!("Canary Shield izleyicisi başlatılamadı: {}", e)
        })?;

        for dir in &watch_dirs {
            if let Err(e) = watcher.watch(dir, RecursiveMode::NonRecursive) {
                for p in &created_decoys {
                    set_hidden_attribute(p, false);
                    let _ = fs::remove_file(p);
                }
                return Err(format!("Klasör izlenemedi ({}): {}", dir.display(), e));
            }
        }

        let watched_keys: HashSet<String> = created_decoys
            .iter()
            .map(|p| normalize_path_key(p))
            .collect();
        let armed_flag = Arc::new(AtomicBool::new(true));
        let armed_thread = armed_flag.clone();

        std::thread::spawn(move || {
            let mut last_alert: HashMap<String, Instant> = HashMap::new();

            for res in rx {
                if !armed_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(event) = res else {
                    continue;
                };

                let is_tamper = matches!(
                    event.kind,
                    EventKind::Modify(_) | EventKind::Remove(_)
                );
                if !is_tamper {
                    continue;
                }

                for path in event.paths {
                    let key = normalize_path_key(&path);
                    if !watched_keys.contains(&key) {
                        continue;
                    }

                    // Debounce bursts of OS notifications for the same tamper action
                    if let Some(prev) = last_alert.get(&key) {
                        if prev.elapsed() < Duration::from_secs(1) {
                            continue;
                        }
                    }
                    last_alert.insert(key, Instant::now());

                    if let Ok(mut t) = threats_detected.lock() {
                        *t += 1;
                    }
                    if let Ok(mut evs) = events.lock() {
                        evs.insert(
                            0,
                            WatcherEvent {
                                timestamp: Utc::now(),
                                file_path: path.to_string_lossy().to_string(),
                                verdict: ThreatLevel::Malicious,
                                score: 100,
                                action: "KRİTİK: Fidye Yazılımı Yem Dosyası Değiştirildi!"
                                    .to_string(),
                            },
                        );
                        if evs.len() > 100 {
                            evs.truncate(100);
                        }
                    }

                    let notify_enabled = settings
                        .lock()
                        .map(|s| s.desktop_notifications)
                        .unwrap_or(true);
                    if notify_enabled {
                        let decoy_name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| path.to_string_lossy().to_string());
                        let msg = format!(
                            "Gizli yem dosyası ({}) değiştirildi veya silindi! Fidye yazılımı aktivitesi tespit edildi.",
                            decoy_name
                        );
                        notify_win::send_threat_notification(
                            "AegisAV KRİTİK: Fidye Yazılımı Alarmı!",
                            &msg,
                        );
                    }
                }
            }
        });

        self.watcher = Some(watcher);
        self.decoy_files = created_decoys;
        self.armed = armed_flag;
        self.running = true;
        Ok(())
    }

    pub fn stop(&mut self) {
        self.armed.store(false, Ordering::SeqCst);
        self.watcher = None;
        for path in self.decoy_files.drain(..) {
            if path.exists() {
                set_hidden_attribute(&path, false);
                let _ = fs::remove_file(&path);
            }
        }
        self.running = false;
    }

    /// Safely tests the Canary Shield alarm pipeline by touching one of the hidden
    /// decoy files (never touching any user files) so the real file watcher triggers.
    pub fn test_trigger(&self) -> Result<String, String> {
        if !self.running || self.decoy_files.is_empty() {
            return Err("Güvenli alarm testi için önce Yem Kalkanı (Canary Shield) başlatılmalıdır.".to_string());
        }
        let target = &self.decoy_files[0];
        let mut file = OpenOptions::new()
            .append(true)
            .open(target)
            .map_err(|e| format!("Yem dosyasına test dokunuşu yapılamadı: {}", e))?;
        writeln!(file, "# Canary test {}", Utc::now().to_rfc3339())
            .map_err(|e| format!("Yem dosyasına test verisi yazılamadı: {}", e))?;
        let _ = file.flush();
        Ok(format!(
            "Güvenli alarm testi tetiklendi ({}). Canlı Olay Günlüğü'nü kontrol edin.",
            target
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| target.to_string_lossy().to_string())
        ))
    }
}

impl Drop for CanaryShield {
    fn drop(&mut self) {
        self.stop();
    }
}
