use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_REG_VALUE: &str = "AegisAV";

const CTX_FILE_KEY: &str = r"HKCU\Software\Classes\*\shell\AegisAVScan";
const CTX_FILE_CMD_KEY: &str = r"HKCU\Software\Classes\*\shell\AegisAVScan\command";
const CTX_DIR_KEY: &str = r"HKCU\Software\Classes\Directory\shell\AegisAVScan";
const CTX_DIR_CMD_KEY: &str = r"HKCU\Software\Classes\Directory\shell\AegisAVScan\command";

fn default_true() -> bool {
    true
}

fn default_scan_hour() -> u8 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub auto_start_windows: bool,
    #[serde(default)]
    pub context_menu_enabled: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    #[serde(default = "default_true")]
    pub auto_scan_usb: bool,
    #[serde(default)]
    pub auto_quarantine: bool,
    #[serde(default)]
    pub excluded_dirs: Vec<String>,
    #[serde(default)]
    pub scheduled_scan_enabled: bool,
    #[serde(default = "default_scan_hour")]
    pub scheduled_scan_hour: u8,
    #[serde(default)]
    pub last_scheduled_scan: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_start_windows: false,
            context_menu_enabled: false,
            minimize_to_tray_on_close: true,
            desktop_notifications: true,
            auto_scan_usb: true,
            auto_quarantine: false,
            excluded_dirs: Vec::new(),
            scheduled_scan_enabled: false,
            scheduled_scan_hour: 3,
            last_scheduled_scan: None,
        }
    }
}

impl AppSettings {
    pub fn settings_path(data_dir: &Path) -> PathBuf {
        data_dir.join("settings.json")
    }

    pub fn load(data_dir: &Path) -> Self {
        let path = Self::settings_path(data_dir);
        let mut settings = if path.exists() {
            fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
                .unwrap_or_default()
        } else {
            let defaults = Self::default();
            let _ = defaults.save(data_dir);
            defaults
        };

        if settings.scheduled_scan_hour > 23 {
            settings.scheduled_scan_hour = 3;
        }

        // Reflect actual registry state if queryable
        #[cfg(windows)]
        {
            if let Some(reg_enabled) = query_windows_autostart() {
                settings.auto_start_windows = reg_enabled;
            }
            if let Some(ctx_enabled) = query_context_menu() {
                settings.context_menu_enabled = ctx_enabled;
            }
        }

        settings
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("Ayarlar klasörü oluşturulamadı: {}", e))?;
        let path = Self::settings_path(data_dir);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Ayarlar serileştirilemedi: {}", e))?;
        fs::write(&path, json).map_err(|e| format!("settings.json yazılamadı: {}", e))?;
        Ok(())
    }

    pub fn add_excluded_dir(&mut self, dir: String) -> bool {
        let trimmed = dir.trim().trim_end_matches(['\\', '/']).to_string();
        if trimmed.is_empty() {
            return false;
        }
        let norm_new = normalize_path_str(&trimmed);
        if self
            .excluded_dirs
            .iter()
            .any(|existing| normalize_path_str(existing) == norm_new)
        {
            return false;
        }
        self.excluded_dirs.push(trimmed);
        true
    }

    pub fn remove_excluded_dir(&mut self, index: usize) -> Option<String> {
        if index < self.excluded_dirs.len() {
            Some(self.excluded_dirs.remove(index))
        } else {
            None
        }
    }
}

pub fn normalize_path_str(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\").to_lowercase();
    // Preserve drive root like "c:\" while trimming trailing slashes on subdirectories
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

pub fn normalize_excluded_dirs(dirs: &[String]) -> Vec<String> {
    dirs.iter()
        .map(|d| normalize_path_str(d))
        .filter(|d| !d.is_empty())
        .collect()
}

pub fn is_path_excluded(path: &Path, normalized_excluded_dirs: &[String]) -> bool {
    if normalized_excluded_dirs.is_empty() {
        return false;
    }
    let p_norm = normalize_path_str(&path.to_string_lossy());
    for excl in normalized_excluded_dirs {
        if p_norm == *excl {
            return true;
        }
        if excl.ends_with('\\') {
            if p_norm.starts_with(excl) {
                return true;
            }
        } else if p_norm.starts_with(excl)
            && p_norm
                .as_bytes()
                .get(excl.len())
                .copied()
                == Some(b'\\')
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
pub fn query_windows_autostart() -> Option<bool> {
    let output = Command::new("reg.exe")
        .args(["query", RUN_REG_KEY, "/v", RUN_REG_VALUE])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    Some(output.status.success())
}

#[cfg(not(windows))]
pub fn query_windows_autostart() -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Uygulama yolu alınamadı: {}", e))?;
        let quoted_exe = format!("\"{}\"", exe_path.to_string_lossy());
        let output = Command::new("reg.exe")
            .args([
                "add",
                RUN_REG_KEY,
                "/v",
                RUN_REG_VALUE,
                "/t",
                "REG_SZ",
                "/d",
                &quoted_exe,
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("reg.exe çalıştırılamadı: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Windows başlangıç kaydı eklenemedi: {}", err.trim()));
        }
        Ok(())
    } else {
        // Check if value exists first so deleting a non-existent key doesn't error
        if query_windows_autostart() == Some(false) {
            return Ok(());
        }
        let output = Command::new("reg.exe")
            .args(["delete", RUN_REG_KEY, "/v", RUN_REG_VALUE, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("reg.exe çalıştırılamadı: {}", e))?;

        if !output.status.success() {
            // Double check if it's already gone
            if query_windows_autostart() == Some(false) {
                return Ok(());
            }
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("Windows başlangıç kaydı silinemedi: {}", err.trim()));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn set_windows_autostart(_enabled: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn reg_key_exists(key: &str) -> Option<bool> {
    let output = Command::new("reg.exe")
        .args(["query", key])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    Some(output.status.success())
}

#[cfg(windows)]
pub fn query_context_menu() -> Option<bool> {
    let file_ok = reg_key_exists(CTX_FILE_KEY)?;
    let dir_ok = reg_key_exists(CTX_DIR_KEY)?;
    Some(file_ok && dir_ok)
}

#[cfg(not(windows))]
pub fn query_context_menu() -> Option<bool> {
    None
}

#[cfg(windows)]
fn run_reg_hidden(args: &[&str], err_prefix: &str) -> Result<(), String> {
    let output = Command::new("reg.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("reg.exe çalıştırılamadı: {}", e))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{}: {}", err_prefix, err.trim()));
    }
    Ok(())
}

#[cfg(windows)]
pub fn sync_context_menu(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Uygulama yolu alınamadı: {}", e))?;
        let exe_str = exe_path.to_string_lossy();
        let icon_val = format!("{},0", exe_str);
        let cmd_val = format!("\"{}\" --scan-gui \"%1\"", exe_str);

        for (base_key, cmd_key) in [
            (CTX_FILE_KEY, CTX_FILE_CMD_KEY),
            (CTX_DIR_KEY, CTX_DIR_CMD_KEY),
        ] {
            run_reg_hidden(
                &[
                    "add",
                    base_key,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    "AegisAV ile Tara",
                    "/f",
                ],
                "Sağ tık menü kaydı eklenemedi",
            )?;
            run_reg_hidden(
                &[
                    "add", base_key, "/v", "Icon", "/t", "REG_SZ", "/d", &icon_val, "/f",
                ],
                "Sağ tık menü ikonu ayarlanamadı",
            )?;
            run_reg_hidden(
                &[
                    "add", cmd_key, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f",
                ],
                "Sağ tık menü komutu eklenemedi",
            )?;
        }
        Ok(())
    } else {
        for key in [CTX_FILE_KEY, CTX_DIR_KEY] {
            if reg_key_exists(key) == Some(false) {
                continue;
            }
            let output = Command::new("reg.exe")
                .args(["delete", key, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("reg.exe çalıştırılamadı: {}", e))?;

            if !output.status.success() && reg_key_exists(key) != Some(false) {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Sağ tık menü kaydı silinemedi: {}", err.trim()));
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn sync_context_menu(_enabled: bool) -> Result<(), String> {
    Ok(())
}
