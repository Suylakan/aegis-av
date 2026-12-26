use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use chrono::Utc;
use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::models::{DetectionFinding, FullScanStatus, PeInfo, ScanReport, ThreatLevel};
use crate::scan_cache::ScanCache;
use crate::settings::{is_path_excluded, normalize_excluded_dirs, AppSettings};
use crate::yara_engine::YaraEngine;

/// Decoded built-in pattern rule (stored XOR-obfuscated in binary to prevent self-detection)
struct DecodedPatternRule {
    name: &'static str,
    category: &'static str,
    description: &'static str,
    patterns: Vec<Vec<u8>>,
    require_all: bool,
    score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDb {
    pub hashes: HashMap<String, String>,
}

impl Default for SignatureDb {
    fn default() -> Self {
        let mut hashes = HashMap::new();
        // Standard EICAR Anti-Malware Test File SHA-256 (standard & with CRLF/LF)
        hashes.insert(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".to_string(),
            "EICAR-Test-File (Standart Antivirüs Test Dosyası)".to_string(),
        );
        hashes.insert(
            "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267".to_string(),
            "EICAR-Test-File (CRLF Varyantı)".to_string(),
        );
        // Well-known historical malware sample hashes (WannaCry, NotPetya, etc.)
        hashes.insert(
            "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa".to_string(),
            "Ransomware.WannaCry.Dropper".to_string(),
        );
        hashes.insert(
            "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745".to_string(),
            "Ransomware.NotPetya".to_string(),
        );
        Self { hashes }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhitelistDb {
    pub hashes: HashMap<String, String>,
}

trait WhitelistLookup: Sync {
    fn contains_hash(&self, sha256: &str) -> bool;
}

impl WhitelistLookup for HashMap<String, String> {
    fn contains_hash(&self, sha256: &str) -> bool {
        self.contains_key(sha256)
    }
}

impl WhitelistLookup for HashSet<String> {
    fn contains_hash(&self, sha256: &str) -> bool {
        self.contains(sha256)
    }
}

pub struct Scanner {
    pub db: SignatureDb,
    db_path: PathBuf,
    pub whitelist: WhitelistDb,
    whitelist_path: PathBuf,
    #[allow(dead_code)]
    data_dir: PathBuf,
    yara_rules: Option<Arc<yara_x::Rules>>,
    yara_rules_count: usize,
    excluded_dirs: Vec<String>,
}

impl Scanner {
    pub fn new(data_dir: &Path) -> Self {
        let db_path = data_dir.join("signatures.json");
        let mut db = if db_path.exists() {
            fs::read_to_string(&db_path)
                .ok()
                .and_then(|s| serde_json::from_str::<SignatureDb>(&s).ok())
                .unwrap_or_default()
        } else {
            let default_db = SignatureDb::default();
            let _ = fs::create_dir_all(data_dir);
            if let Ok(json) = serde_json::to_string_pretty(&default_db) {
                let _ = fs::write(&db_path, json);
            }
            default_db
        };

        // Purge noisy legacy OpenThreatFeed hashes (high false positives like jquery-min.js)
        let before_purge = db.hashes.len();
        db.hashes.retain(|_, v| v != "OpenThreatFeed.KnownMalware");
        if db.hashes.len() != before_purge {
            if let Ok(json) = serde_json::to_string_pretty(&db) {
                let _ = fs::write(&db_path, json);
            }
        }

        let whitelist_path = data_dir.join("whitelist.json");
        let whitelist = if whitelist_path.exists() {
            fs::read_to_string(&whitelist_path)
                .ok()
                .and_then(|s| serde_json::from_str::<WhitelistDb>(&s).ok())
                .unwrap_or_default()
        } else {
            WhitelistDb::default()
        };

        let yara_rules = YaraEngine::load(data_dir);
        let yara_rules_count = yara_rules
            .as_deref()
            .map(YaraEngine::rule_count)
            .unwrap_or(0);
        let excluded_dirs = normalize_excluded_dirs(&AppSettings::load(data_dir).excluded_dirs);

        Self {
            db,
            db_path,
            whitelist,
            whitelist_path,
            data_dir: data_dir.to_path_buf(),
            yara_rules,
            yara_rules_count,
            excluded_dirs,
        }
    }

    pub fn set_excluded_dirs(&mut self, dirs: Vec<String>) {
        self.excluded_dirs = normalize_excluded_dirs(&dirs);
    }

    #[allow(dead_code)]
    pub fn excluded_dirs(&self) -> Vec<String> {
        self.excluded_dirs.clone()
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        is_path_excluded(path, &self.excluded_dirs)
    }

    pub fn yara_rules_count(&self) -> usize {
        self.yara_rules_count
    }

    pub fn yara_rules(&self) -> Option<Arc<yara_x::Rules>> {
        self.yara_rules.clone()
    }

    pub fn set_yara_rules(&mut self, rules: Arc<yara_x::Rules>) -> usize {
        let count = YaraEngine::rule_count(&rules);
        self.yara_rules = Some(rules);
        self.yara_rules_count = count;
        count
    }

    #[allow(dead_code)]
    pub fn reload_yara(&mut self) -> usize {
        self.yara_rules = YaraEngine::load(&self.data_dir);
        self.yara_rules_count = self
            .yara_rules
            .as_deref()
            .map(YaraEngine::rule_count)
            .unwrap_or(0);
        self.yara_rules_count
    }

    pub fn add_to_whitelist(&mut self, sha256: String, note: String) -> Result<(), String> {
        let normalized = sha256.trim().to_lowercase();
        if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Geçersiz SHA-256 hash formatı (64 hex karakter olmalı)".to_string());
        }
        self.whitelist.hashes.insert(normalized, note);
        if let Some(parent) = self.whitelist_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(&self.whitelist).map_err(|e| e.to_string())?;
        fs::write(&self.whitelist_path, json).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn remove_from_whitelist(&mut self, sha256: &str) -> Result<(), String> {
        let normalized = sha256.trim().to_lowercase();
        self.whitelist.hashes.remove(&normalized);
        if let Some(parent) = self.whitelist_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(&self.whitelist).map_err(|e| e.to_string())?;
        fs::write(&self.whitelist_path, json).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_whitelist(&self) -> Vec<(String, String)> {
        let mut items: Vec<(String, String)> = self
            .whitelist
            .hashes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        items
    }

    #[allow(dead_code)]
    pub fn is_whitelisted(&self, sha256: &str) -> bool {
        let normalized = sha256.trim().to_lowercase();
        self.whitelist.hashes.contains_key(&normalized)
    }

    pub fn whitelist_hashes(&self) -> HashSet<String> {
        self.whitelist.hashes.keys().cloned().collect()
    }

    pub fn add_signature(&mut self, sha256: String, name: String) -> Result<(), String> {
        let normalized = sha256.trim().to_lowercase();
        if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Geçersiz SHA-256 hash formatı (64 hex karakter olmalı)".to_string());
        }
        self.db.hashes.insert(normalized, name);
        let json = serde_json::to_string_pretty(&self.db).map_err(|e| e.to_string())?;
        fs::write(&self.db_path, json).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn signature_count(&self) -> usize {
        self.db.hashes.len()
    }

    /// Fetches verified SHA-256 malware hashes and family names from Abuse.ch MalwareBazaar API v1.
    /// Requires a free Auth-Key from https://bazaar.abuse.ch/.
    pub fn update_from_malwarebazaar(&mut self, auth_key: &str) -> Result<(usize, usize), String> {
        let key = auth_key.trim();
        if key.is_empty() {
            return Err(
                "Abuse.ch MalwareBazaar güncellemesi için ücretsiz bir Auth-Key gereklidir. https://bazaar.abuse.ch/ adresinden ücretsiz Auth-Key alabilirsiniz."
                    .to_string(),
            );
        }

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(20))
            .build();

        let resp = agent
            .post("https://mb-api.abuse.ch/api/v1/")
            .set("Auth-Key", key)
            .send_form(&[("query", "get_recent"), ("selector", "100")])
            .map_err(|e| format!("MalwareBazaar sunucusuna bağlanılamadı: {}", e))?;

        let body = resp
            .into_string()
            .map_err(|e| format!("MalwareBazaar yanıtı okunamadı: {}", e))?;

        let parsed: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| format!("MalwareBazaar JSON yanıtı ayrıştırılamadı: {}", e))?;

        let status = parsed
            .get("query_status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        if status != "ok" {
            return Err(format!(
                "MalwareBazaar API hatası ({}). Auth-Key değerini kontrol edin.",
                status
            ));
        }

        let mut added = 0usize;
        if let Some(items) = parsed.get("data").and_then(|v| v.as_array()) {
            for item in items {
                let Some(sha256_raw) = item.get("sha256_hash").and_then(|v| v.as_str()) else {
                    continue;
                };
                let sha256 = sha256_raw.trim().to_lowercase();
                if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                    continue;
                }

                let family = item
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("VerifiedMalware");
                let label = format!("MalwareBazaar.{}", family);

                if !self.db.hashes.contains_key(&sha256) {
                    self.db.hashes.insert(sha256, label);
                    added += 1;
                }
            }
        }

        let json = serde_json::to_string_pretty(&self.db).map_err(|e| e.to_string())?;
        fs::write(&self.db_path, json).map_err(|e| e.to_string())?;
        Ok((added, self.db.hashes.len()))
    }

    pub fn scan_path(&self, target: &Path) -> Result<Vec<ScanReport>, String> {
        if !target.exists() {
            return Err(format!("Hedef yol bulunamadı: {}", target.display()));
        }

        if target.is_file() {
            if self.is_excluded(target) {
                return Ok(Vec::new());
            }
            return Ok(vec![self.scan_file(target)?]);
        }

        let excluded_ref = &self.excluded_dirs;
        let files: Vec<PathBuf> = WalkDir::new(target)
            .max_depth(6)
            .into_iter()
            .filter_entry(|e| !is_path_excluded(e.path(), excluded_ref))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect();

        if files.len() <= 4 {
            let mut reports = Vec::with_capacity(files.len());
            for path in &files {
                if let Ok(report) = self.scan_file(path) {
                    reports.push(report);
                }
            }
            return Ok(reports);
        }

        let num_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16))
            .unwrap_or(8)
            .min(files.len());

        let next_idx = AtomicU64::new(0);
        let hashes = &self.db.hashes;
        let whitelist = &self.whitelist.hashes;
        let yara_rules = self.yara_rules.as_deref();
        let files_ref = &files;
        let next_idx_ref = &next_idx;

        let reports = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(num_workers);
            for _ in 0..num_workers {
                handles.push(s.spawn(move || {
                    let mut local_reports = Vec::new();
                    let mut yara_scanner = yara_rules.map(YaraEngine::new_scanner);
                    loop {
                        let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed) as usize;
                        if idx >= files_ref.len() {
                            break;
                        }
                        if let Ok(report) = scan_file_with_hashes_and_yara(
                            &files_ref[idx],
                            hashes,
                            whitelist,
                            yara_scanner.as_mut(),
                        ) {
                            local_reports.push(report);
                        }
                    }
                    local_reports
                }));
            }

            let mut all = Vec::with_capacity(files.len());
            for h in handles {
                if let Ok(mut chunk) = h.join() {
                    all.append(&mut chunk);
                }
            }
            all
        });

        Ok(reports)
    }

    pub fn scan_file(&self, path: &Path) -> Result<ScanReport, String> {
        scan_file_with_hashes(
            path,
            &self.db.hashes,
            &self.whitelist.hashes,
            self.yara_rules.as_deref(),
        )
    }
}

/// Checks whether a file has a valid Windows Authenticode digital signature using WinVerifyTrust.
/// Uses WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL to avoid any network stall.
#[cfg(windows)]
pub fn is_authenticode_signed(path: &Path) -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *mut Guid,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            hwnd: *mut c_void,
            pg_action_id: *mut Guid,
            p_wvt_data: *mut c_void,
        ) -> i32;
    }

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: std::ptr::null_mut(),
        pg_known_subject: std::ptr::null_mut(),
    };

    let mut wvt_data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null_mut(),
        dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let hwnd = (-1isize) as *mut c_void; // INVALID_HANDLE_VALUE

    let status = unsafe {
        WinVerifyTrust(
            hwnd,
            &mut action_guid,
            (&mut wvt_data as *mut WinTrustData).cast(),
        )
    };

    // Always close the verification state to release WinVerifyTrust resources
    wvt_data.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            hwnd,
            &mut action_guid,
            (&mut wvt_data as *mut WinTrustData).cast(),
        );
    }

    status == 0
}

#[cfg(not(windows))]
pub fn is_authenticode_signed(_path: &Path) -> bool {
    false
}

/// Fast zero-allocation case-insensitive ASCII substring search.
/// `needle_lower` must be all lowercase ASCII bytes.
#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if haystack.len() < nlen {
        return false;
    }
    let first_lower = needle_lower[0];
    let first_upper = first_lower.to_ascii_uppercase();
    let end = haystack.len() - nlen;

    let mut i = 0;
    while i <= end {
        let b = haystack[i];
        if b == first_lower || b == first_upper {
            let mut matched = true;
            let mut j = 1;
            while j < nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_deep_scan_ext(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "exe"
            | "dll"
            | "sys"
            | "scr"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "jse"
            | "hta"
            | "wsf"
            | "com"
            | "pif"
            | "msi"
            | "jar"
            | "zip"
    )
}

fn is_executable_script_or_binary_ext(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "bat" | "cmd" | "ps1" | "vbs" | "hta" | "wsf" | "jse" | "exe" | "scr" | "com" | "pif"
    )
}

fn is_pe_ext(ext_lower: &str) -> bool {
    matches!(ext_lower, "exe" | "dll" | "sys" | "scr")
}

fn should_run_yara(is_mz: bool, ext_lower: &str) -> bool {
    if matches!(
        ext_lower,
        "txt"
            | "log"
            | "md"
            | "json"
            | "xml"
            | "csv"
            | "ini"
            | "cfg"
            | "yml"
            | "yaml"
            | "toml"
            | "html"
            | "htm"
            | "css"
            | "map"
    ) {
        return false;
    }
    is_mz
        || is_executable_script_or_binary_ext(ext_lower)
        || is_pe_ext(ext_lower)
        || matches!(
            ext_lower,
            "js" | "mjs" | "cjs" | "msi" | "jar" | "elf" | "ocx" | "cpl" | "drv" | "lnk"
        )
}

fn current_exe_canonical() -> Option<&'static PathBuf> {
    static CURRENT_EXE: OnceLock<Option<PathBuf>> = OnceLock::new();
    CURRENT_EXE
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| fs::canonicalize(p).ok())
        })
        .as_ref()
}

fn current_exe_name_lower() -> Option<&'static str> {
    static CURRENT_EXE_NAME: OnceLock<Option<String>> = OnceLock::new();
    CURRENT_EXE_NAME
        .get_or_init(|| {
            current_exe_canonical()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .as_deref()
}

fn current_exe_sha256() -> Option<&'static str> {
    static CURRENT_EXE_SHA256: OnceLock<Option<String>> = OnceLock::new();
    CURRENT_EXE_SHA256
        .get_or_init(|| {
            let exe_path = current_exe_canonical()?;
            let bytes = fs::read(exe_path).ok()?;
            Some(compute_sha256(&bytes))
        })
        .as_deref()
}

fn current_exe_target_dir() -> Option<&'static PathBuf> {
    static CURRENT_TARGET_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    CURRENT_TARGET_DIR
        .get_or_init(|| {
            let exe = current_exe_canonical()?;
            let parent = exe.parent()?;
            let grand = parent.parent()?;
            if grand
                .file_name()
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case("target"))
                .unwrap_or(false)
            {
                Some(grand.to_path_buf())
            } else {
                None
            }
        })
        .as_ref()
}

fn is_aegis_binary_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("aegisav.exe")
        || name.eq_ignore_ascii_case("aegis-av.exe")
        || name.eq_ignore_ascii_case("aegis_av.exe")
}

fn is_current_exe(path: &Path) -> bool {
    let Some(file_name) = path.file_name() else {
        return false;
    };
    let name_str = file_name.to_string_lossy();

    let matches_self_name = current_exe_name_lower()
        .map(|self_name| name_str.eq_ignore_ascii_case(self_name))
        .unwrap_or(false);

    if matches_self_name {
        if let Some(self_path) = current_exe_canonical() {
            if let Ok(canon) = fs::canonicalize(path) {
                if &canon == self_path {
                    return true;
                }
            }
        }
    }

    // Also protect sibling AegisAV binaries in our own Cargo target\ directory
    if is_aegis_binary_name(&name_str) {
        if let Some(target_dir) = current_exe_target_dir() {
            if let Ok(canon) = fs::canonicalize(path) {
                if canon.starts_with(target_dir) {
                    return true;
                }
            }
        }
    }

    false
}

/// Lightweight cached CIRCL Hashlookup (NSRL) known-good check.
/// Only called when a file is about to be marked Suspicious; fails closed to `false` if offline.
fn is_known_good_nsrl(sha256: &str) -> bool {
    static NSRL_CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = NSRL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if let Ok(guard) = cache.lock() {
        if let Some(&known) = guard.get(sha256) {
            return known;
        }
    }

    let url = format!("https://hashlookup.circl.lu/lookup/sha256/{}", sha256);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(2))
        .build();

    let is_known = match agent.get(&url).call() {
        Ok(resp) => resp.status() == 200,
        Err(_) => false,
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 10_000 {
            guard.clear();
        }
        guard.insert(sha256.to_string(), is_known);
    }

    is_known
}

fn scan_file_with_hashes<W: WhitelistLookup>(
    path: &Path,
    hashes: &HashMap<String, String>,
    whitelist: &W,
    yara_rules: Option<&yara_x::Rules>,
) -> Result<ScanReport, String> {
    let mut yara_scanner = yara_rules.map(YaraEngine::new_scanner);
    scan_file_with_hashes_and_yara(path, hashes, whitelist, yara_scanner.as_mut())
}

fn scan_file_with_hashes_and_yara<W: WhitelistLookup>(
    path: &Path,
    hashes: &HashMap<String, String>,
    whitelist: &W,
    mut yara_scanner: Option<&mut yara_x::Scanner<'_>>,
) -> Result<ScanReport, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("Dosya okunamadı: {}", e))?;
    let file_size = metadata.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Instant Clean for 0-byte files
    if file_size == 0 {
        return Ok(ScanReport {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            file_size: 0,
            sha256: "empty-file".to_string(),
            entropy: 0.0,
            score: 0,
            verdict: ThreatLevel::Clean,
            findings: Vec::new(),
            pe_info: None,
            scanned_at: Utc::now(),
            auto_quarantined: false,
            digitally_signed: false,
        });
    }

    // Self-protection: never flag our own running executable
    if is_current_exe(path) {
        return Ok(ScanReport {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            file_size,
            sha256: "self-executable".to_string(),
            entropy: 0.0,
            score: 0,
            verdict: ThreatLevel::Clean,
            findings: Vec::new(),
            pe_info: None,
            scanned_at: Utc::now(),
            auto_quarantined: false,
            digitally_signed: false,
        });
    }

    // Streaming-capable limits: never skip executables > 50 MB!
    // Read up to 16 MB head slice into RAM (or up to 25 MB for ZIP archives) and hash large files via 64 KB streaming.
    const HEAD_SCAN_LIMIT: u64 = 16 * 1024 * 1024;
    const MAX_ZIP_SCAN_SIZE: u64 = 25 * 1024 * 1024;
    const MAX_STREAMING_HASH_SIZE: u64 = 1024 * 1024 * 1024;
    const MAX_YARA_FILE_SIZE: usize = 8 * 1024 * 1024;

    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_deep_ext = is_deep_scan_ext(&ext_lower);
    let lower_name = file_name.to_lowercase();
    let matched_double_ext = DOUBLE_EXT_PATTERNS
        .iter()
        .copied()
        .find(|pat| lower_name.ends_with(pat));

    // Fast Magic-Byte Triage (inspects EVERY file — reads only first 128 bytes for non-executable/archive extensions)
    let mut file = File::open(path).map_err(|e| format!("Dosya açılamadı: {}", e))?;
    let mut header = [0u8; 128];
    let header_read = file
        .read(&mut header)
        .map_err(|e| format!("Dosya başlığı okunamadı: {}", e))?;
    let header_slice = &header[..header_read];

    let is_mz = header_read >= 2 && &header_slice[..2] == b"MZ";
    let is_zip_magic = header_read >= 4 && &header_slice[..4] == b"PK\x03\x04";
    let is_eicar_magic = header_read >= 4
        && (&header_slice[..4] == b"X5O!"
            || contains_ascii_ignore_case(header_slice, b"x5o!"));

    if !is_deep_ext && !is_mz && !is_zip_magic && !is_eicar_magic && matched_double_ext.is_none() {
        return Ok(ScanReport {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            file_size,
            sha256: "fast-triage-clean".to_string(),
            entropy: 0.0,
            score: 0,
            verdict: ThreatLevel::Clean,
            findings: Vec::new(),
            pe_info: None,
            scanned_at: Utc::now(),
            auto_quarantined: false,
            digitally_signed: false,
        });
    }

    let is_zip = ext_lower == "zip" || is_zip_magic;

    // Read full file into memory if <= 16 MB (or ZIP <= 25 MB for archive inspection).
    // For larger files (> 16 MB), read only the first 16 MB head_slice into RAM and compute
    // the full-file SHA-256 via constant-memory 64 KB streaming (up to 1 GB cap).
    let read_full_in_memory =
        file_size <= HEAD_SCAN_LIMIT || (is_zip && file_size <= MAX_ZIP_SCAN_SIZE);

    let (data, sha256) = if read_full_in_memory {
        let mut buf = Vec::with_capacity(file_size as usize);
        buf.extend_from_slice(header_slice);
        if (header_read as u64) < file_size {
            file.read_to_end(&mut buf)
                .map_err(|e| format!("Dosya içeriği okunamadı: {}", e))?;
        }
        let hash = compute_sha256(&buf);
        (buf, hash)
    } else {
        let head_cap = HEAD_SCAN_LIMIT.min(file_size) as usize;
        let mut head_slice = Vec::with_capacity(head_cap);
        head_slice.extend_from_slice(header_slice);
        let remaining = HEAD_SCAN_LIMIT.saturating_sub(header_read as u64);
        if remaining > 0 {
            file.take(remaining)
                .read_to_end(&mut head_slice)
                .map_err(|e| format!("Dosya başlık bloğu okunamadı: {}", e))?;
        }
        let hash = if file_size <= MAX_STREAMING_HASH_SIZE {
            compute_sha256_streaming(path)?
        } else {
            "stream-hash-capped-over-1gb".to_string()
        };
        (head_slice, hash)
    };

    // Self-protection by SHA-256: never flag a copy of our own running executable
    if current_exe_sha256().is_some_and(|self_hash| self_hash == sha256) {
        return Ok(ScanReport {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            file_size,
            sha256,
            entropy: 0.0,
            score: 0,
            verdict: ThreatLevel::Clean,
            findings: Vec::new(),
            pe_info: None,
            scanned_at: Utc::now(),
            auto_quarantined: false,
            digitally_signed: false,
        });
    }

    // 0. User Whitelist Check (always returns Clean with score 0)
    if whitelist.contains_hash(&sha256) {
        return Ok(ScanReport {
            file_path: path.to_string_lossy().to_string(),
            file_name,
            file_size,
            sha256,
            entropy: 0.0,
            score: 0,
            verdict: ThreatLevel::Clean,
            findings: Vec::new(),
            pe_info: None,
            scanned_at: Utc::now(),
            auto_quarantined: false,
            digitally_signed: false,
        });
    }

    let mut findings = Vec::new();
    let mut total_score: u32 = 0;

    // 1. Exact SHA-256 Signature Check (always takes priority, even for signed files)
    let is_known_malware = if let Some(malware_name) = hashes.get(&sha256) {
        findings.push(DetectionFinding {
            category: "signature".to_string(),
            rule_name: "SHA256_KnownMalware".to_string(),
            description: format!("Bilinen zararlı imzası eşleşti: {}", malware_name),
            score: 100,
        });
        total_score = total_score.saturating_add(100);
        true
    } else {
        false
    };

    let mut cached_signed: Option<bool> = None;
    let mut digitally_signed = false;

    // 2. Filename / Double Extension Heuristics
    if let Some(pat) = matched_double_ext {
        findings.push(DetectionFinding {
            category: "heuristic".to_string(),
            rule_name: "DoubleExtensionMasquerade".to_string(),
            description: format!("Sahte çift uzantı tespit edildi ({})", pat),
            score: 55,
        });
        total_score = total_score.saturating_add(55);
    }

    // 3. Pure-Rust Pattern Rules (XOR-obfuscated at compile time, decoded once via OnceLock):
    // - Always run EICAR_Test_Signature on ALL deep-scanned files (including .txt with EICAR magic)
    // - Run executable script heuristics ONLY on real executable script/binary types
    let run_script_heuristics = is_executable_script_or_binary_ext(&ext_lower);
    for rule in pattern_rules() {
        let is_eicar = rule.name == "EICAR_Test_Signature";
        if !is_eicar && !run_script_heuristics {
            continue;
        }
        let matched = if rule.require_all {
            rule.patterns
                .iter()
                .all(|p| contains_ascii_ignore_case(&data, p.as_slice()))
        } else {
            rule.patterns
                .iter()
                .any(|p| contains_ascii_ignore_case(&data, p.as_slice()))
        };
        if matched {
            findings.push(DetectionFinding {
                category: rule.category.to_string(),
                rule_name: rule.name.to_string(),
                description: rule.description.to_string(),
                score: rule.score,
            });
            total_score = total_score.saturating_add(rule.score);
        }
    }

    // 4. PE Executable Analysis (Windows .exe / .dll / .scr) + Certificate Table & File Pumping check
    let mut has_embedded_sig = false;
    let mut pe_info = if is_mz {
        analyze_pe(
            &data,
            file_size,
            path,
            &mut cached_signed,
            &mut has_embedded_sig,
            &mut findings,
            &mut total_score,
        )
    } else {
        None
    };

    // 4b. Turbo YARA-X (YARA Forge Core) Scan:
    // Run on unsigned executable/script files (!has_embedded_sig), scanning up to first 8 MB (250ms timeout).
    if let Some(scanner) = yara_scanner.as_deref_mut() {
        if !has_embedded_sig && should_run_yara(is_mz, &ext_lower) {
            let yara_slice = &data[..data.len().min(MAX_YARA_FILE_SIZE)];
            let matches = YaraEngine::scan_bytes_with_scanner(scanner, yara_slice);
            for rule_id in matches {
                findings.push(DetectionFinding {
                    category: "yara_forge".to_string(),
                    rule_name: rule_id.clone(),
                    description: format!("YARA Forge Core kuralı eşleşti: {}", rule_id),
                    score: 80,
                });
                total_score = total_score.saturating_add(80);
            }
        }
    }

    // 4c. In-Memory ZIP Archive Scanning (with Zip-Bomb protection)
    if is_zip && file_size <= MAX_ZIP_SCAN_SIZE && total_score < 100 {
        scan_zip_archive(
            &data,
            hashes,
            yara_scanner,
            &mut findings,
            &mut total_score,
        );
    }

    // Entropy: for PE files use max executable section entropy (never hash/scan whole 50 MB PE for entropy);
    // for non-PE files cap entropy sample to first 256 KB for speed.
    let entropy = if let Some(ref pe) = pe_info {
        pe.max_section_entropy
    } else {
        let sample_len = data.len().min(256 * 1024);
        shannon_entropy(&data[..sample_len])
    };

    // 5. Lazy Authenticode Verification:
    // - If ANY threat/heuristic matched (total_score > 0), run real WinVerifyTrust to prevent spoofed signatures.
    // - If 0 threats matched and PE has an embedded Authenticode Certificate Table, mark digitally_signed = true
    //   without blocking 20ms per clean DLL.
    if !is_known_malware && total_score > 0 {
        let is_signed = *cached_signed.get_or_insert_with(|| is_authenticode_signed(path));
        if is_signed {
            digitally_signed = true;
            findings.clear();
            total_score = 0;
            if let Some(ref mut pe) = pe_info {
                pe.suspicious_imports.clear();
            }
        }
    } else if !is_known_malware && total_score == 0 && has_embedded_sig {
        digitally_signed = true;
    }

    let mut capped_score = total_score.min(100);
    let mut verdict = if capped_score >= 75 {
        ThreatLevel::Malicious
    } else if capped_score >= 50 {
        ThreatLevel::Suspicious
    } else {
        ThreatLevel::Clean
    };

    // 6. CIRCL Hashlookup (NSRL) Known-Good Cross-Check:
    // Only queried when a file is about to be marked Suspicious (zero slowdown on Clean files).
    if !is_known_malware
        && verdict == ThreatLevel::Suspicious
        && sha256.len() == 64
        && is_known_good_nsrl(&sha256)
    {
        verdict = ThreatLevel::Clean;
        capped_score = 0;
        findings.clear();
        if let Some(ref mut pe) = pe_info {
            pe.suspicious_imports.clear();
        }
    }

    Ok(ScanReport {
        file_path: path.to_string_lossy().to_string(),
        file_name,
        file_size,
        sha256,
        entropy: (entropy * 100.0).round() / 100.0,
        score: capped_score,
        verdict,
        findings,
        pe_info,
        scanned_at: Utc::now(),
        auto_quarantined: false,
        digitally_signed,
    })
}

const DOUBLE_EXT_PATTERNS: &[&str] = &[
    ".pdf.exe",
    ".docx.exe",
    ".xlsx.exe",
    ".jpg.exe",
    ".png.exe",
    ".txt.exe",
    ".mp4.exe",
    ".zip.exe",
    ".pdf.scr",
    ".doc.bat",
    ".pdf.vbs",
    ".jpg.scr",
];

fn scan_zip_archive(
    data: &[u8],
    hashes: &HashMap<String, String>,
    mut yara_scanner: Option<&mut yara_x::Scanner<'_>>,
    findings: &mut Vec<DetectionFinding>,
    total_score: &mut u32,
) {
    const MAX_ZIP_ENTRIES: usize = 64;
    const MAX_ENTRY_UNCOMPRESSED_SIZE: u64 = 15 * 1024 * 1024;
    const ZIP_BOMB_UNCOMPRESSED_THRESHOLD: u64 = 100 * 1024 * 1024;
    const MAX_INNER_YARA_SIZE: usize = 8 * 1024 * 1024;

    let mut archive = match zip::ZipArchive::new(Cursor::new(data)) {
        Ok(a) => a,
        Err(_) => return,
    };

    let inspect_count = archive.len().min(MAX_ZIP_ENTRIES);
    for i in 0..inspect_count {
        if *total_score >= 100 {
            break;
        }

        let entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };

        if !entry.is_file() {
            continue;
        }

        let entry_name = entry.name().to_string();
        let uncompressed_size = entry.size();
        let compressed_size = entry.compressed_size();

        // Zip-bomb heuristic: claimed uncompressed size > 100 MB with compression ratio > 100x
        if uncompressed_size > ZIP_BOMB_UNCOMPRESSED_THRESHOLD
            && uncompressed_size > compressed_size.saturating_mul(100)
        {
            findings.push(DetectionFinding {
                category: "archive_heuristic".to_string(),
                rule_name: "ZipBombSuspected".to_string(),
                description: format!(
                    "[Arşiv: {}] Şüpheli ZIP bombası tespit edildi (sıkıştırılmış: {} B, açılmış: {} B).",
                    entry_name, compressed_size, uncompressed_size
                ),
                score: 45,
            });
            *total_score = total_score.saturating_add(45);
            if *total_score >= 100 {
                break;
            }
            continue;
        }

        // Double extension masquerading inside archive
        let lower_entry_name = entry_name.to_lowercase();
        for pat in DOUBLE_EXT_PATTERNS {
            if lower_entry_name.ends_with(pat) {
                findings.push(DetectionFinding {
                    category: "heuristic".to_string(),
                    rule_name: "DoubleExtensionInArchive".to_string(),
                    description: format!(
                        "[Arşiv: {}] Sahte çift uzantı tespit edildi ({})",
                        entry_name, pat
                    ),
                    score: 55,
                });
                *total_score = total_score.saturating_add(55);
                break;
            }
        }
        if *total_score >= 100 {
            break;
        }

        // Read entry bytes safely in memory with strict 15 MB cap
        let mut inner_bytes =
            Vec::with_capacity(uncompressed_size.min(MAX_ENTRY_UNCOMPRESSED_SIZE) as usize);
        if entry
            .take(MAX_ENTRY_UNCOMPRESSED_SIZE)
            .read_to_end(&mut inner_bytes)
            .is_err()
        {
            continue;
        }

        // SHA-256 signature match on inner entry
        let inner_sha256 = compute_sha256(&inner_bytes);
        if let Some(malware_name) = hashes.get(&inner_sha256) {
            findings.push(DetectionFinding {
                category: "signature".to_string(),
                rule_name: "ArchiveKnownMalware".to_string(),
                description: format!(
                    "[Arşiv: {}] Bilinen zararlı imzası eşleşti: {}",
                    entry_name, malware_name
                ),
                score: 100,
            });
            *total_score = total_score.saturating_add(100);
            break;
        }

        let inner_ext_lower = Path::new(&entry_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let inner_is_exec_script = is_executable_script_or_binary_ext(&inner_ext_lower);
        let inner_is_mz = inner_bytes.len() >= 2 && &inner_bytes[..2] == b"MZ";

        // Built-in XOR-decoded pattern rules: EICAR on all entries, script rules on exec/script types
        for rule in pattern_rules() {
            let is_eicar = rule.name == "EICAR_Test_Signature";
            if !is_eicar && !inner_is_exec_script {
                continue;
            }
            let matched = if rule.require_all {
                rule.patterns
                    .iter()
                    .all(|p| contains_ascii_ignore_case(&inner_bytes, p.as_slice()))
            } else {
                rule.patterns
                    .iter()
                    .any(|p| contains_ascii_ignore_case(&inner_bytes, p.as_slice()))
            };
            if matched {
                findings.push(DetectionFinding {
                    category: rule.category.to_string(),
                    rule_name: rule.name.to_string(),
                    description: format!("[Arşiv: {}] {}", entry_name, rule.description),
                    score: rule.score,
                });
                *total_score = total_score.saturating_add(rule.score);
                if *total_score >= 100 {
                    break;
                }
            }
        }
        if *total_score >= 100 {
            break;
        }

        // YARA-X scan on inner executable/script entries (<= 8 MB)
        if let Some(scanner) = yara_scanner.as_deref_mut() {
            if inner_bytes.len() <= MAX_INNER_YARA_SIZE
                && should_run_yara(inner_is_mz, &inner_ext_lower)
            {
                let matches = YaraEngine::scan_bytes_with_scanner(scanner, &inner_bytes);
                for rule_id in matches {
                    findings.push(DetectionFinding {
                        category: "yara_forge".to_string(),
                        rule_name: "ArchiveYaraMatch".to_string(),
                        description: format!(
                            "[Arşiv: {}] YARA Forge Core kuralı eşleşti: {}",
                            entry_name, rule_id
                        ),
                        score: 80,
                    });
                    *total_score = total_score.saturating_add(80);
                    if *total_score >= 100 {
                        break;
                    }
                }
            }
        }
        if *total_score >= 100 {
            break;
        }
    }
}

const PATTERN_XOR_KEY: u8 = 0x5A;

// Compile-time XOR-obfuscated pattern bytes (XOR 0x5A) so neither AegisAV.exe nor .o artifacts
// ever contain plaintext EICAR or malware signature strings.
const PAT_EICAR: &[u8] = &[
    0x22, 0x6f, 0x35, 0x7b, 0x2a, 0x7f, 0x1a, 0x3b, 0x2a, 0x01, 0x6e, 0x06, 0x2a, 0x20, 0x22, 0x6f,
    0x6e, 0x72, 0x2a, 0x04, 0x73, 0x6d, 0x39, 0x39, 0x73, 0x6d, 0x27, 0x7e, 0x3f, 0x33, 0x39, 0x3b,
    0x28, 0x77, 0x29, 0x2e, 0x3b, 0x34, 0x3e, 0x3b, 0x28, 0x3e, 0x77, 0x3b, 0x34, 0x2e, 0x33, 0x2c,
    0x33, 0x28, 0x2f, 0x29, 0x77, 0x2e, 0x3f, 0x29, 0x2e, 0x77, 0x3c, 0x33, 0x36, 0x3f, 0x7b, 0x7e,
    0x32, 0x71, 0x32, 0x70,
];
const PAT_PS_SHELL: &[u8] = &[0x2a, 0x35, 0x2d, 0x3f, 0x28, 0x29, 0x32, 0x3f, 0x36, 0x36];
const PAT_PS_ENC: &[u8] = &[
    0x77, 0x3f, 0x34, 0x39, 0x35, 0x3e, 0x3f, 0x3e, 0x39, 0x35, 0x37, 0x37, 0x3b, 0x34, 0x3e,
];
const PAT_PS_HIDDEN: &[u8] = &[
    0x77, 0x2d, 0x33, 0x34, 0x3e, 0x35, 0x2d, 0x29, 0x2e, 0x23, 0x36, 0x3f, 0x7a, 0x32, 0x33, 0x3e,
    0x3e, 0x3f, 0x34,
];
const PAT_PS_DLSTR: &[u8] = &[
    0x3e, 0x35, 0x2d, 0x34, 0x36, 0x35, 0x3b, 0x3e, 0x29, 0x2e, 0x28, 0x33, 0x34, 0x3d, 0x72,
];
const PAT_PS_IEX: &[u8] = &[
    0x33, 0x34, 0x2c, 0x35, 0x31, 0x3f, 0x77, 0x3f, 0x22, 0x2a, 0x28, 0x3f, 0x29, 0x29, 0x33, 0x35,
    0x34,
];
const PAT_RANSOM_VSS: &[u8] = &[
    0x2c, 0x29, 0x29, 0x3b, 0x3e, 0x37, 0x33, 0x34, 0x7a, 0x3e, 0x3f, 0x36, 0x3f, 0x2e, 0x3f, 0x7a,
    0x29, 0x32, 0x3b, 0x3e, 0x35, 0x2d, 0x29,
];
const PAT_RANSOM_WMIC: &[u8] = &[
    0x2d, 0x37, 0x33, 0x39, 0x7a, 0x29, 0x32, 0x3b, 0x3e, 0x35, 0x2d, 0x39, 0x35, 0x2a, 0x23, 0x7a,
    0x3e, 0x3f, 0x36, 0x3f, 0x2e, 0x3f,
];
const PAT_RANSOM_BCD: &[u8] = &[
    0x38, 0x39, 0x3e, 0x3f, 0x3e, 0x33, 0x2e, 0x7a, 0x75, 0x29, 0x3f, 0x2e, 0x7a, 0x21, 0x3e, 0x3f,
    0x3c, 0x3b, 0x2f, 0x36, 0x2e, 0x27, 0x7a, 0x28, 0x3f, 0x39, 0x35, 0x2c, 0x3f, 0x28, 0x23, 0x3f,
    0x34, 0x3b, 0x38, 0x36, 0x3f, 0x3e, 0x7a, 0x34, 0x35,
];
const PAT_DEF_RT: &[u8] = &[
    0x29, 0x3f, 0x2e, 0x77, 0x37, 0x2a, 0x2a, 0x28, 0x3f, 0x3c, 0x3f, 0x28, 0x3f, 0x34, 0x39, 0x3f,
    0x7a, 0x77, 0x3e, 0x33, 0x29, 0x3b, 0x38, 0x36, 0x3f, 0x28, 0x3f, 0x3b, 0x36, 0x2e, 0x33, 0x37,
    0x3f, 0x37, 0x35, 0x34, 0x33, 0x2e, 0x35, 0x28, 0x33, 0x34, 0x3d,
];
const PAT_DEF_EX: &[u8] = &[
    0x3b, 0x3e, 0x3e, 0x77, 0x37, 0x2a, 0x2a, 0x28, 0x3f, 0x3c, 0x3f, 0x28, 0x3f, 0x34, 0x39, 0x3f,
    0x7a, 0x77, 0x3f, 0x22, 0x39, 0x36, 0x2f, 0x29, 0x33, 0x35, 0x34, 0x2a, 0x3b, 0x2e, 0x32,
];
const PAT_CRED_CHROME: &[u8] = &[
    0x06, 0x3d, 0x35, 0x35, 0x3d, 0x36, 0x3f, 0x06, 0x39, 0x32, 0x28, 0x35, 0x37, 0x3f, 0x06, 0x2f,
    0x29, 0x3f, 0x28, 0x7a, 0x3e, 0x3b, 0x2e, 0x3b, 0x06, 0x3e, 0x3f, 0x3c, 0x3b, 0x2f, 0x36, 0x2e,
    0x06, 0x36, 0x35, 0x3d, 0x33, 0x34, 0x7a, 0x3e, 0x3b, 0x2e, 0x3b,
];
const PAT_CRED_DPAPI: &[u8] = &[
    0x39, 0x28, 0x23, 0x2a, 0x2e, 0x2f, 0x34, 0x2a, 0x28, 0x35, 0x2e, 0x3f, 0x39, 0x2e, 0x3e, 0x3b,
    0x2e, 0x3b,
];

#[inline(never)]
fn decode_xor(encoded: &[u8]) -> Vec<u8> {
    let key = std::hint::black_box(PATTERN_XOR_KEY);
    let slice = std::hint::black_box(encoded);
    slice
        .iter()
        .map(|&b| std::hint::black_box(b) ^ key)
        .collect()
}

fn pattern_rules() -> &'static [DecodedPatternRule] {
    static RULES: OnceLock<Vec<DecodedPatternRule>> = OnceLock::new();
    RULES
        .get_or_init(|| {
            vec![
                DecodedPatternRule {
                    name: "EICAR_Test_Signature",
                    category: "signature",
                    description: "Standart EICAR antivirüs test dizesi tespit edildi.",
                    patterns: vec![decode_xor(PAT_EICAR)],
                    require_all: true,
                    score: 100,
                },
                DecodedPatternRule {
                    name: "PowerShell_Encoded_Hidden",
                    category: "heuristic",
                    description:
                        "Gizli pencere ve şifreli (Base64) PowerShell çalıştırma komutu tespit edildi.",
                    patterns: vec![
                        decode_xor(PAT_PS_SHELL),
                        decode_xor(PAT_PS_ENC),
                        decode_xor(PAT_PS_HIDDEN),
                    ],
                    require_all: true,
                    score: 65,
                },
                DecodedPatternRule {
                    name: "PowerShell_DownloadCradle",
                    category: "heuristic",
                    description:
                        "İnternetten doğrudan bellek içi betik indiren PowerShell kalıbı tespit edildi.",
                    patterns: vec![decode_xor(PAT_PS_DLSTR), decode_xor(PAT_PS_IEX)],
                    require_all: true,
                    score: 55,
                },
                DecodedPatternRule {
                    name: "Ransomware_ShadowCopy_Delete",
                    category: "heuristic",
                    description:
                        "Windows gölge kopyalarını (yedekleri) silme komutu tespit edildi (fidye yazılımı davranışı).",
                    patterns: vec![
                        decode_xor(PAT_RANSOM_VSS),
                        decode_xor(PAT_RANSOM_WMIC),
                        decode_xor(PAT_RANSOM_BCD),
                    ],
                    require_all: false,
                    score: 80,
                },
                DecodedPatternRule {
                    name: "Defender_Tampering_Command",
                    category: "heuristic",
                    description:
                        "Windows Defender'ı devre dışı bırakmaya veya istisna eklemeye çalışan komut tespit edildi.",
                    patterns: vec![decode_xor(PAT_DEF_RT), decode_xor(PAT_DEF_EX)],
                    require_all: false,
                    score: 75,
                },
                DecodedPatternRule {
                    name: "Credential_Stealer_Indicators",
                    category: "heuristic",
                    description:
                        "Tarayıcı veritabanı veya kripto cüzdan hedefli bilgi hırsızı (infostealer) dizeleri tespit edildi.",
                    patterns: vec![decode_xor(PAT_CRED_CHROME), decode_xor(PAT_CRED_DPAPI)],
                    require_all: true,
                    score: 60,
                },
            ]
        })
        .as_slice()
}

fn analyze_pe(
    data: &[u8],
    file_size: u64,
    path: &Path,
    cached_signed: &mut Option<bool>,
    has_embedded_sig: &mut bool,
    findings: &mut Vec<DetectionFinding>,
    total_score: &mut u32,
) -> Option<PeInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }

    let pe = PE::parse(data).ok()?;

    // Ultra-fast embedded Authenticode Certificate Table check (0.001ms, zero Win32 syscalls)
    *has_embedded_sig = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|opt| opt.data_directories.get_certificate_table())
        .map(|dir| dir.size > 0)
        .unwrap_or(false);

    let mut max_section_entropy: f64 = 0.0;

    // IMAGE_SCN_MEM_EXECUTE: only inspect executable code sections, skipping .rsrc/.rdata/.reloc
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const MAX_SECTION_ENTROPY_SAMPLE: usize = 512 * 1024;

    for section in &pe.sections {
        if (section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 {
            continue;
        }
        let sec_name = section
            .name()
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        if matches!(sec_name.as_str(), ".rsrc" | ".rdata" | ".reloc") {
            continue;
        }

        let start = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        if start < data.len() && size > 0 {
            let end = (start + size.min(MAX_SECTION_ENTROPY_SAMPLE)).min(data.len());
            let ent = shannon_entropy(&data[start..end]);
            if ent > max_section_entropy {
                max_section_entropy = ent;
            }
        }
    }

    // Track only high-confidence malicious Win32 API combinations (never score benign APIs alone)
    let mut has_virtual_alloc_ex = false;
    let mut has_write_process_memory = false;
    let mut has_create_remote_thread = false;
    let mut has_nt_unmap_view = false;
    let mut has_queue_user_apc = false;
    let mut has_set_windows_hook_ex = false;
    let mut has_get_async_key_state = false;
    let mut has_mini_dump_write_dump = false;
    let mut has_crypt_unprotect_data = false;

    for imp in &pe.imports {
        let name = imp.name.as_ref();
        if name.contains("VirtualAllocEx") {
            has_virtual_alloc_ex = true;
        } else if name.contains("WriteProcessMemory") {
            has_write_process_memory = true;
        } else if name.contains("CreateRemoteThread") {
            has_create_remote_thread = true;
        } else if name.contains("NtUnmapViewOfSection") {
            has_nt_unmap_view = true;
        } else if name.contains("QueueUserAPC") {
            has_queue_user_apc = true;
        } else if name.contains("SetWindowsHookEx") {
            has_set_windows_hook_ex = true;
        } else if name.contains("GetAsyncKeyState") {
            has_get_async_key_state = true;
        } else if name.contains("MiniDumpWriteDump") {
            has_mini_dump_write_dump = true;
        } else if name.contains("CryptUnprotectData") {
            has_crypt_unprotect_data = true;
        }
    }

    let has_injection_triad = has_virtual_alloc_ex
        && has_write_process_memory
        && (has_create_remote_thread || has_nt_unmap_view || has_queue_user_apc);
    let has_keylogger_combo = has_set_windows_hook_ex && has_get_async_key_state;
    let has_cred_theft_combo = has_mini_dump_write_dump && has_crypt_unprotect_data;
    let has_packed_exec_section = max_section_entropy > 7.65;

    let mut suspicious_imports = Vec::new();

    if has_packed_exec_section || has_injection_triad || has_keylogger_combo || has_cred_theft_combo
    {
        let is_signed = *cached_signed.get_or_insert_with(|| is_authenticode_signed(path));
        if !is_signed {
            if has_packed_exec_section {
                findings.push(DetectionFinding {
                    category: "pe_heuristic".to_string(),
                    rule_name: "PackedPESection".to_string(),
                    description: format!(
                        "İmzasız PE çalıştırılabilir kod bölümünde çok yüksek entropi ({:.2}) — paketlenmiş (UPX/Crypter) olabilir.",
                        max_section_entropy
                    ),
                    score: 30,
                });
                *total_score = total_score.saturating_add(30);
            }

            let mut combo_score: u32 = 0;
            if has_injection_triad {
                suspicious_imports.push(
                    "Process Injection Üçlüsü (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread/NtUnmapViewOfSection/QueueUserAPC)".to_string(),
                );
                combo_score = combo_score.saturating_add(55);
            }
            if has_keylogger_combo {
                suspicious_imports.push(
                    "Keylogger Kombinasyonu (SetWindowsHookEx + GetAsyncKeyState)".to_string(),
                );
                combo_score = combo_score.saturating_add(40);
            }
            if has_cred_theft_combo {
                suspicious_imports.push(
                    "Kimlik Bilgisi Hırsızlığı Kombinasyonu (MiniDumpWriteDump + CryptUnprotectData)"
                        .to_string(),
                );
                combo_score = combo_score.saturating_add(45);
            }

            if !suspicious_imports.is_empty() {
                findings.push(DetectionFinding {
                    category: "pe_heuristic".to_string(),
                    rule_name: "SuspiciousWin32Imports".to_string(),
                    description: format!(
                        "İmzasız PE dosyasında {} adet yüksek riskli zararlı API kombinasyonu tespit edildi.",
                        suspicious_imports.len()
                    ),
                    score: combo_score,
                });
                *total_score = total_score.saturating_add(combo_score);
            }
        }
    }

    // File Pumping (Binary Padding / Overlay) detection for unsigned large PE files (> 20 MB):
    // Detects massive low-entropy zero/junk overlays appended to evade antivirus file-size limits,
    // while avoiding false positives on legitimate compressed installers (NSIS/InnoSetup entropy ~7.8).
    const FILE_PUMPING_MIN_SIZE: u64 = 20 * 1024 * 1024;
    if !*has_embedded_sig && file_size > FILE_PUMPING_MIN_SIZE {
        let pe_end: u64 = pe
            .sections
            .iter()
            .map(|s| {
                u64::from(s.pointer_to_raw_data).saturating_add(u64::from(s.size_of_raw_data))
            })
            .max()
            .unwrap_or(0);
        let overlay_size = file_size.saturating_sub(pe_end);
        if pe_end > 0
            && overlay_size >= FILE_PUMPING_MIN_SIZE
            && overlay_size.saturating_mul(100) / file_size >= 60
        {
            let is_signed = *cached_signed.get_or_insert_with(|| is_authenticode_signed(path));
            if !is_signed {
                if let Some(overlay_entropy) =
                    sample_overlay_entropy(path, pe_end, overlay_size, file_size)
                {
                    if overlay_entropy < 1.5 {
                        findings.push(DetectionFinding {
                            category: "pe_heuristic".to_string(),
                            rule_name: "BinaryPadding_FilePumping".to_string(),
                            description: format!(
                                "İmzasız .exe dosyasında antivirüs boyut sınırlarını aşmak için eklenmiş düşük entropili ({:.2}) devasa dolgu katmanı ({:.1} MB overlay — File Pumping / Binary Padding) tespit edildi.",
                                overlay_entropy,
                                overlay_size as f64 / (1024.0 * 1024.0)
                            ),
                            score: 55,
                        });
                        *total_score = total_score.saturating_add(55);
                    }
                }
            }
        }
    }

    Some(PeInfo {
        is_pe: true,
        is_64bit: pe.is_64,
        section_count: pe.sections.len(),
        max_section_entropy: (max_section_entropy * 100.0).round() / 100.0,
        suspicious_imports,
    })
}

fn sample_overlay_entropy(path: &Path, pe_end: u64, overlay_size: u64, file_size: u64) -> Option<f64> {
    const SAMPLE_SIZE: usize = 65_536;
    let mut file = File::open(path).ok()?;
    let mut samples = Vec::with_capacity(SAMPLE_SIZE * 2);

    let mid_offset = pe_end.saturating_add(overlay_size / 2);
    if file.seek(SeekFrom::Start(mid_offset)).is_ok() {
        let _ = (&file).take(SAMPLE_SIZE as u64).read_to_end(&mut samples);
    }

    let tail_offset = file_size.saturating_sub(SAMPLE_SIZE as u64);
    if file.seek(SeekFrom::Start(tail_offset)).is_ok() {
        let _ = (&file).take(SAMPLE_SIZE as u64).read_to_end(&mut samples);
    }

    if samples.is_empty() {
        return None;
    }
    Some(shannon_entropy(&samples))
}

pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Computes the full-file SHA-256 digest using a constant 64 KB BufReader chunk loop.
pub fn compute_sha256_streaming(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("Dosya açılamadı: {}", e))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    loop {
        let chunk = reader
            .fill_buf()
            .map_err(|e| format!("Dosya okunamadı: {}", e))?;
        if chunk.is_empty() {
            break;
        }
        hasher.update(chunk);
        let len = chunk.len();
        reader.consume(len);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub struct FullScanManager {
    pub status: Arc<Mutex<FullScanStatus>>,
    cancel_flag: Arc<Mutex<Arc<AtomicBool>>>,
    run_id: Arc<AtomicU64>,
}

impl FullScanManager {
    pub fn new() -> Self {
        Self {
            status: Arc::new(Mutex::new(FullScanStatus::default())),
            cancel_flag: Arc::new(Mutex::new(Arc::new(AtomicBool::new(false)))),
            run_id: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn get_status(&self) -> FullScanStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        let st = self.status.lock().unwrap();
        st.running && !st.cancelled && !st.finished
    }

    pub fn cancel(&self) {
        if let Ok(flag) = self.cancel_flag.lock() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Ok(mut st) = self.status.lock() {
            if st.running {
                st.cancelled = true;
                st.running = false;
                st.finished = true;
                st.current_file = "Tarama kullanıcı tarafından durduruldu.".to_string();
            }
        }
    }

    pub fn start(
        &self,
        mode: String,
        scanner_db: SignatureDb,
        whitelist: HashSet<String>,
        yara_rules: Option<Arc<yara_x::Rules>>,
        excluded_dirs: Vec<String>,
        data_dir: PathBuf,
        total_scans: Arc<Mutex<u64>>,
        threats_detected: Arc<Mutex<u64>>,
    ) -> Result<(), String> {
        {
            let mut st = self.status.lock().unwrap();
            if st.running && !st.cancelled && !st.finished {
                return Err("Zaten aktif bir sistem taraması çalışıyor.".to_string());
            }
            *st = FullScanStatus {
                running: true,
                mode: mode.clone(),
                files_scanned: 0,
                threats_found: 0,
                skipped_files: 0,
                signed_safe_count: 0,
                cached_hits: 0,
                current_file: "Tarama hazırlanıyor...".to_string(),
                elapsed_secs: 0,
                finished: false,
                cancelled: false,
                threats: Vec::new(),
            };
        }

        let cancel_arc = Arc::new(AtomicBool::new(false));
        if let Ok(mut flag) = self.cancel_flag.lock() {
            *flag = cancel_arc.clone();
        }
        let my_run_id = self.run_id.fetch_add(1, Ordering::SeqCst) + 1;
        let run_id_arc = self.run_id.clone();
        let status_arc = self.status.clone();

        let targets = build_scan_targets(&mode);
        let target_summary = if mode == "full" {
            let drives: Vec<String> = targets
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            if drives.is_empty() {
                "Tüm Sürücüler".to_string()
            } else {
                format!("Tüm Sürücüler ({})", drives.join(", "))
            }
        } else {
            "Hızlı Hedefler (İndirilenler, Masaüstü, Belgeler, Temp, Başlangıç)".to_string()
        };
        let excluded_norm = normalize_excluded_dirs(&excluded_dirs);
        let quarantine_dir_lower = data_dir
            .join("quarantine")
            .to_string_lossy()
            .to_lowercase();

        std::thread::spawn(move || {
            let hashes = Arc::new(scanner_db.hashes);
            let whitelist_arc = Arc::new(whitelist);
            let start_time = Instant::now();

            let yara_count = yara_rules
                .as_deref()
                .map(YaraEngine::rule_count)
                .unwrap_or(0);
            let cache_fp = ScanCache::compute_fingerprint(hashes.len(), yara_count);
            let scan_cache = Arc::new(ScanCache::load(&data_dir, &cache_fp));
            let new_clean_entries: Arc<Mutex<Vec<(String, u64, u64)>>> =
                Arc::new(Mutex::new(Vec::new()));

            let files_scanned_atomic = Arc::new(AtomicU64::new(0));
            let skipped_files_atomic = Arc::new(AtomicU64::new(0));
            let threats_found_atomic = Arc::new(AtomicU64::new(0));
            let signed_safe_atomic = Arc::new(AtomicU64::new(0));
            let cached_hits_atomic = Arc::new(AtomicU64::new(0));

            let num_workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 16))
                .unwrap_or(8);

            // Bounded channel of path batches (path, size_hint, mtime_secs) for low contention
            let (tx, rx) = mpsc::sync_channel::<Vec<(PathBuf, u64, u64)>>(num_workers * 4);
            let rx_shared = Arc::new(Mutex::new(rx));

            // Spawn parallel worker threads
            let mut worker_handles = Vec::with_capacity(num_workers);
            for _ in 0..num_workers {
                let rx_clone = rx_shared.clone();
                let hashes_clone = hashes.clone();
                let whitelist_clone = whitelist_arc.clone();
                let yara_clone = yara_rules.clone();
                let cancel_clone = cancel_arc.clone();
                let status_clone = status_arc.clone();
                let total_scans_clone = total_scans.clone();
                let threats_detected_clone = threats_detected.clone();
                let scanned_counter = files_scanned_atomic.clone();
                let skipped_counter = skipped_files_atomic.clone();
                let threats_counter = threats_found_atomic.clone();
                let signed_counter = signed_safe_atomic.clone();
                let cached_counter = cached_hits_atomic.clone();
                let new_clean_clone = new_clean_entries.clone();

                worker_handles.push(std::thread::spawn(move || {
                    let mut local_scanned_flush: u64 = 0;
                    let mut local_new_clean: Vec<(String, u64, u64)> = Vec::new();
                    let mut last_ui_sync = Instant::now();
                    let mut yara_scanner = yara_clone.as_deref().map(YaraEngine::new_scanner);

                    loop {
                        if cancel_clone.load(Ordering::Relaxed) {
                            break;
                        }

                        // Non-blocking try_recv loop so workers exit within <10ms on cancel
                        let batch = loop {
                            if cancel_clone.load(Ordering::Relaxed) {
                                break None;
                            }
                            let recv_res = {
                                let guard = match rx_clone.lock() {
                                    Ok(g) => g,
                                    Err(_) => break None,
                                };
                                guard.try_recv()
                            };
                            match recv_res {
                                Ok(b) => break Some(b),
                                Err(mpsc::TryRecvError::Empty) => {
                                    std::thread::sleep(Duration::from_millis(5));
                                }
                                Err(mpsc::TryRecvError::Disconnected) => break None,
                            }
                        };

                        let Some(batch) = batch else {
                            break;
                        };

                        for (path, _size_hint, mtime_hint) in batch {
                            if cancel_clone.load(Ordering::Relaxed) {
                                break;
                            }

                            match scan_file_with_hashes_and_yara(
                                &path,
                                &hashes_clone,
                                whitelist_clone.as_ref(),
                                yara_scanner.as_mut(),
                            ) {
                                Ok(report) => {
                                    if cancel_clone.load(Ordering::Relaxed) {
                                        break;
                                    }

                                    let scanned_now =
                                        scanned_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                    local_scanned_flush += 1;

                                    if report.verdict == ThreatLevel::Clean {
                                        if report.digitally_signed {
                                            signed_counter.fetch_add(1, Ordering::Relaxed);
                                        }
                                        if report.file_size > 0 && mtime_hint > 0 {
                                            local_new_clean.push((
                                                path.to_string_lossy().to_string(),
                                                report.file_size,
                                                mtime_hint,
                                            ));
                                            if local_new_clean.len() >= 256 {
                                                if let Ok(mut buf) = new_clean_clone.lock() {
                                                    if buf.len() < 500_000 {
                                                        buf.append(&mut local_new_clean);
                                                    } else {
                                                        local_new_clean.clear();
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if report.verdict != ThreatLevel::Clean {
                                        let threats_now =
                                            threats_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                        if let Ok(mut t) = threats_detected_clone.lock() {
                                            *t += 1;
                                        }
                                        if local_scanned_flush > 0 {
                                            if let Ok(mut n) = total_scans_clone.lock() {
                                                *n += local_scanned_flush;
                                            }
                                            local_scanned_flush = 0;
                                        }
                                        // Immediately update status when a threat is found
                                        if !cancel_clone.load(Ordering::Relaxed) {
                                            if let Ok(mut st) = status_clone.lock() {
                                                if st.running && !st.cancelled {
                                                    st.files_scanned = scanned_now;
                                                    st.skipped_files =
                                                        skipped_counter.load(Ordering::Relaxed);
                                                    st.signed_safe_count =
                                                        signed_counter.load(Ordering::Relaxed);
                                                    st.cached_hits =
                                                        cached_counter.load(Ordering::Relaxed);
                                                    st.threats_found = threats_now;
                                                    st.elapsed_secs =
                                                        start_time.elapsed().as_secs();
                                                    st.current_file = report.file_path.clone();
                                                    if st.threats.len() < 200 {
                                                        st.threats.push(report);
                                                    }
                                                }
                                            }
                                        }
                                        last_ui_sync = Instant::now();
                                    } else if last_ui_sync.elapsed() >= Duration::from_millis(150) {
                                        if local_scanned_flush > 0 {
                                            if let Ok(mut n) = total_scans_clone.lock() {
                                                *n += local_scanned_flush;
                                            }
                                            local_scanned_flush = 0;
                                        }
                                        if !cancel_clone.load(Ordering::Relaxed) {
                                            if let Ok(mut st) = status_clone.try_lock() {
                                                if st.running && !st.cancelled {
                                                    st.files_scanned =
                                                        scanned_counter.load(Ordering::Relaxed);
                                                    st.skipped_files =
                                                        skipped_counter.load(Ordering::Relaxed);
                                                    st.signed_safe_count =
                                                        signed_counter.load(Ordering::Relaxed);
                                                    st.cached_hits =
                                                        cached_counter.load(Ordering::Relaxed);
                                                    st.threats_found =
                                                        threats_counter.load(Ordering::Relaxed);
                                                    st.elapsed_secs =
                                                        start_time.elapsed().as_secs();
                                                    st.current_file =
                                                        path.to_string_lossy().to_string();
                                                }
                                            }
                                        }
                                        last_ui_sync = Instant::now();
                                    }
                                }
                                Err(_) => {
                                    skipped_counter.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }

                    // Flush any remaining scanned count & new clean entries
                    if local_scanned_flush > 0 {
                        if let Ok(mut n) = total_scans_clone.lock() {
                            *n += local_scanned_flush;
                        }
                    }
                    if !local_new_clean.is_empty() {
                        if let Ok(mut buf) = new_clean_clone.lock() {
                            if buf.len() < 500_000 {
                                buf.append(&mut local_new_clean);
                            }
                        }
                    }
                }));
            }

            const BATCH_SIZE: usize = 64;
            let mut batch: Vec<(PathBuf, u64, u64)> = Vec::with_capacity(BATCH_SIZE);
            let mut local_cached_flush: u64 = 0;
            let mut last_producer_sync = Instant::now();

            'outer: for root in targets {
                if cancel_arc.load(Ordering::Relaxed) {
                    break 'outer;
                }
                if !root.exists() {
                    continue;
                }
                let walker = WalkDir::new(&root)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| {
                        if is_path_excluded(e.path(), &excluded_norm) {
                            return false;
                        }
                        let p = e.path().to_string_lossy().to_lowercase();
                        if p.contains(&quarantine_dir_lower)
                            || p.contains("$recycle.bin")
                            || p.contains("system volume information")
                            || p.contains("\\windows\\winsxs")
                            || p.contains("\\windows\\servicing")
                        {
                            return false;
                        }
                        true
                    });

                for entry in walker.flatten() {
                    if cancel_arc.load(Ordering::Relaxed) {
                        break 'outer;
                    }

                    if !entry.file_type().is_file() {
                        continue;
                    }

                    let path = entry.path();
                    // Windows WalkDir reads metadata from FindNextFileW without calling File::open
                    let meta_info = entry.metadata().ok().and_then(|m| {
                        let size = m.len();
                        let mtime_secs = m
                            .modified()
                            .ok()?
                            .duration_since(UNIX_EPOCH)
                            .ok()?
                            .as_secs();
                        Some((size, mtime_secs))
                    });

                    if let Some((size, mtime_secs)) = meta_info {
                        if size > 0 && scan_cache.is_clean_cached(path, size, mtime_secs) {
                            files_scanned_atomic.fetch_add(1, Ordering::Relaxed);
                            cached_hits_atomic.fetch_add(1, Ordering::Relaxed);
                            local_cached_flush += 1;

                            if last_producer_sync.elapsed() >= Duration::from_millis(150) {
                                if local_cached_flush > 0 {
                                    if let Ok(mut n) = total_scans.lock() {
                                        *n += local_cached_flush;
                                    }
                                    local_cached_flush = 0;
                                }
                                if !cancel_arc.load(Ordering::Relaxed) {
                                    if let Ok(mut st) = status_arc.try_lock() {
                                        if st.running && !st.cancelled {
                                            st.files_scanned =
                                                files_scanned_atomic.load(Ordering::Relaxed);
                                            st.skipped_files =
                                                skipped_files_atomic.load(Ordering::Relaxed);
                                            st.signed_safe_count =
                                                signed_safe_atomic.load(Ordering::Relaxed);
                                            st.cached_hits =
                                                cached_hits_atomic.load(Ordering::Relaxed);
                                            st.threats_found =
                                                threats_found_atomic.load(Ordering::Relaxed);
                                            st.elapsed_secs = start_time.elapsed().as_secs();
                                            st.current_file = path.to_string_lossy().to_string();
                                        }
                                    }
                                }
                                last_producer_sync = Instant::now();
                            }
                            continue;
                        }
                    }

                    let (size_hint, mtime_hint) = meta_info.unwrap_or((0, 0));
                    batch.push((path.to_path_buf(), size_hint, mtime_hint));
                    if batch.len() >= BATCH_SIZE {
                        let to_send = std::mem::replace(&mut batch, Vec::with_capacity(BATCH_SIZE));
                        let mut pending = Some(to_send);
                        while let Some(chunk) = pending.take() {
                            if cancel_arc.load(Ordering::Relaxed) {
                                break 'outer;
                            }
                            match tx.try_send(chunk) {
                                Ok(()) => break,
                                Err(mpsc::TrySendError::Full(returned)) => {
                                    pending = Some(returned);
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => {
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }

            if local_cached_flush > 0 {
                if let Ok(mut n) = total_scans.lock() {
                    *n += local_cached_flush;
                }
            }

            if !batch.is_empty() && !cancel_arc.load(Ordering::Relaxed) {
                let mut pending = Some(batch);
                while let Some(chunk) = pending.take() {
                    if cancel_arc.load(Ordering::Relaxed) {
                        break;
                    }
                    match tx.try_send(chunk) {
                        Ok(()) => break,
                        Err(mpsc::TrySendError::Full(returned)) => {
                            pending = Some(returned);
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                }
            }

            // Close channel so workers exit once all queued batches are drained
            drop(tx);
            for handle in worker_handles {
                let _ = handle.join();
            }

            let was_cancelled = cancel_arc.load(Ordering::SeqCst);
            let files_scanned = files_scanned_atomic.load(Ordering::Relaxed);
            let skipped_files = skipped_files_atomic.load(Ordering::Relaxed);
            let signed_safe_count = signed_safe_atomic.load(Ordering::Relaxed);
            let cached_hits = cached_hits_atomic.load(Ordering::Relaxed);
            let threats_found = threats_found_atomic.load(Ordering::Relaxed);
            let duration_secs = start_time.elapsed().as_secs();
            let mut threat_names = Vec::new();

            // Guard finalization: only update shared status if no newer scan has started,
            // and never flip `running` back on if `cancel()` already stopped it.
            if run_id_arc.load(Ordering::SeqCst) == my_run_id {
                if let Ok(mut st) = status_arc.lock() {
                    st.files_scanned = files_scanned;
                    st.skipped_files = skipped_files;
                    st.signed_safe_count = signed_safe_count;
                    st.cached_hits = cached_hits;
                    st.threats_found = threats_found;
                    st.running = false;
                    st.finished = true;
                    st.cancelled = was_cancelled || st.cancelled;
                    st.elapsed_secs = duration_secs;
                    st.current_file = if st.cancelled {
                        "Tarama kullanıcı tarafından durduruldu.".to_string()
                    } else {
                        "Tarama tamamlandı.".to_string()
                    };
                    threat_names = st
                        .threats
                        .iter()
                        .take(20)
                        .map(|r| r.file_name.clone())
                        .collect();
                }
            }

            // Merge newly scanned clean files into ScanCache and persist atomically
            let pending_clean = new_clean_entries
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            if !pending_clean.is_empty() {
                if let Ok(mut cache) = Arc::try_unwrap(scan_cache) {
                    for (p, size, mtime_secs) in pending_clean {
                        cache.insert_clean(Path::new(&p), size, mtime_secs);
                    }
                    cache.save(&data_dir);
                }
            }

            crate::history::HistoryStore::append(
                &data_dir,
                crate::history::ScanHistoryEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    mode,
                    target: target_summary,
                    files_scanned,
                    signed_safe_count,
                    threats_found,
                    duration_secs,
                    cancelled: was_cancelled,
                    threat_names,
                },
            );
        });

        Ok(())
    }
}

fn build_scan_targets(mode: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if mode == "full" {
        // Detect all mounted Windows drive letters (C:\ .. Z:\)
        for letter in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if root.exists() {
                dirs.push(root);
            }
        }
        return dirs;
    }

    // Quick Scan: high-risk user & startup locations
    if let Some(d) = dirs::download_dir() {
        dirs.push(d);
    }
    if let Some(d) = dirs::desktop_dir() {
        dirs.push(d);
    }
    if let Some(d) = dirs::document_dir() {
        dirs.push(d);
    }
    if let Ok(temp) = std::env::var("TEMP") {
        dirs.push(PathBuf::from(temp));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("aegisav_test_{}_{}", prefix, uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("failed to create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn clean_txt_with_script_keywords_stays_clean() {
        let tmp = TempTestDir::new("scanner_clean_txt");
        let scanner = Scanner::new(&tmp.path().join("data"));
        let txt_path = tmp.path().join("notes.txt");
        fs::write(
            &txt_path,
            "Documentation note: vssadmin delete shadows and powershell -encodedcommand -windowstyle hidden",
        )
        .unwrap();

        let report = scanner.scan_file(&txt_path).unwrap();
        assert_eq!(report.verdict, ThreatLevel::Clean);
        assert_eq!(report.score, 0);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn malicious_bat_and_double_ext_pdf_exe_flagged() {
        let tmp = TempTestDir::new("scanner_malicious");
        let scanner = Scanner::new(&tmp.path().join("data"));

        let bat_path = tmp.path().join("ransom_sim.bat");
        fs::write(&bat_path, "@echo off\r\nvssadmin delete shadows /all /quiet\r\n").unwrap();
        let bat_report = scanner.scan_file(&bat_path).unwrap();
        assert_eq!(bat_report.verdict, ThreatLevel::Malicious);
        assert!(bat_report.score >= 75);

        let pdf_exe_path = tmp.path().join("invoice.pdf.exe");
        fs::write(
            &pdf_exe_path,
            "powershell -encodedcommand SQBFAFgA -windowstyle hidden",
        )
        .unwrap();
        let pdf_exe_report = scanner.scan_file(&pdf_exe_path).unwrap();
        assert_eq!(pdf_exe_report.verdict, ThreatLevel::Malicious);
        assert!(pdf_exe_report
            .findings
            .iter()
            .any(|f| f.rule_name == "DoubleExtensionMasquerade"));
    }

    #[test]
    fn zip_archive_clean_and_malicious_bat() {
        let tmp = TempTestDir::new("scanner_zip");
        let scanner = Scanner::new(&tmp.path().join("data"));

        // Clean ZIP
        let clean_zip_path = tmp.path().join("clean.zip");
        {
            let file = File::create(&clean_zip_path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("readme.txt", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"Hello from a clean archive.").unwrap();
            zip.finish().unwrap();
        }
        let clean_report = scanner.scan_file(&clean_zip_path).unwrap();
        assert_eq!(clean_report.verdict, ThreatLevel::Clean);

        // Malicious ZIP containing a malicious .bat
        let bad_zip_path = tmp.path().join("infected.zip");
        {
            let file = File::create(&bad_zip_path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("dropper.bat", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n")
                .unwrap();
            zip.finish().unwrap();
        }
        let bad_report = scanner.scan_file(&bad_zip_path).unwrap();
        assert_eq!(bad_report.verdict, ThreatLevel::Malicious);
        assert!(
            bad_report
                .findings
                .iter()
                .any(|f| f.description.contains("[Arşiv: dropper.bat]")),
            "expected [Arşiv: ...] finding, got: {:?}",
            bad_report.findings
        );
    }

    #[test]
    fn whitelist_add_remove_roundtrip() {
        let tmp = TempTestDir::new("scanner_whitelist");
        let data_dir = tmp.path().join("data");
        let mut scanner = Scanner::new(&data_dir);

        let sample_path = tmp.path().join("script.bat");
        fs::write(&sample_path, "@echo off\r\nvssadmin delete shadows /all\r\n").unwrap();

        let initial = scanner.scan_file(&sample_path).unwrap();
        assert_eq!(initial.verdict, ThreatLevel::Malicious);
        let hash = initial.sha256.clone();

        scanner
            .add_to_whitelist(hash.clone(), "Unit test trusted".to_string())
            .unwrap();
        assert!(scanner.is_whitelisted(&hash));
        assert!(scanner.list_whitelist().iter().any(|(h, _)| h == &hash));

        let whitelisted_report = scanner.scan_file(&sample_path).unwrap();
        assert_eq!(whitelisted_report.verdict, ThreatLevel::Clean);
        assert_eq!(whitelisted_report.score, 0);

        // Persistence across reload
        let reloaded = Scanner::new(&data_dir);
        assert!(reloaded.is_whitelisted(&hash));

        scanner.remove_from_whitelist(&hash).unwrap();
        assert!(!scanner.is_whitelisted(&hash));

        let after_remove = scanner.scan_file(&sample_path).unwrap();
        assert_eq!(after_remove.verdict, ThreatLevel::Malicious);
    }

    #[test]
    fn shannon_entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&vec![0x42u8; 512]), 0.0);

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let max_ent = shannon_entropy(&all_bytes);
        assert!((max_ent - 8.0).abs() < 1e-9, "expected ~8.0, got {}", max_ent);

        let text_ent = shannon_entropy(b"The quick brown fox jumps over the lazy dog.");
        assert!(text_ent > 0.0 && text_ent < 8.0);
    }

    #[test]
    fn fast_triage_catches_eicar_txt_and_disguised_zip_png() {
        let tmp = TempTestDir::new("scanner_fast_triage");
        let scanner = Scanner::new(&tmp.path().join("data"));

        // 1. EICAR inside .txt must still be caught by 128-byte magic-byte triage
        let eicar_path = tmp.path().join("eicar_test.txt");
        let eicar_bytes = decode_xor(PAT_EICAR);
        fs::write(&eicar_path, &eicar_bytes).unwrap();
        let eicar_report = scanner.scan_file(&eicar_path).unwrap();
        assert_eq!(eicar_report.verdict, ThreatLevel::Malicious);
        assert_eq!(eicar_report.score, 100);

        // 2. Disguised ZIP (.png with PK\x03\x04 header containing malicious .bat) must be caught
        let disguised_png = tmp.path().join("photo.png");
        {
            let file = File::create(&disguised_png).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("evil.bat", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n")
                .unwrap();
            zip.finish().unwrap();
        }
        let disguised_report = scanner.scan_file(&disguised_png).unwrap();
        assert_eq!(disguised_report.verdict, ThreatLevel::Malicious);

        // 3. Normal .png (non-MZ/non-ZIP/non-EICAR) returns instant fast-triage Clean
        let normal_png = tmp.path().join("clean.png");
        fs::write(&normal_png, b"\x89PNG\r\n\x1a\nnormal image bytes").unwrap();
        let clean_report = scanner.scan_file(&normal_png).unwrap();
        assert_eq!(clean_report.verdict, ThreatLevel::Clean);
        assert_eq!(clean_report.sha256, "fast-triage-clean");
    }

    #[test]
    fn full_scan_cancel_stops_status_immediately() {
        let mgr = FullScanManager::new();
        {
            let mut st = mgr.status.lock().unwrap();
            st.running = true;
            st.finished = false;
            st.cancelled = false;
        }
        assert!(mgr.is_running());
        mgr.cancel();
        let st = mgr.get_status();
        assert!(!st.running);
        assert!(st.cancelled);
        assert!(st.finished);
        assert!(!mgr.is_running());
    }

    #[test]
    fn streaming_sha256_matches_in_memory_sha256() {
        let tmp = TempTestDir::new("scanner_streaming_sha256");
        let file_path = tmp.path().join("sample_200kb.bin");

        // Build > 3x 64 KB chunk payload with non-trivial byte distribution
        let payload: Vec<u8> = (0..(200 * 1024))
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        fs::write(&file_path, &payload).unwrap();

        let in_mem = compute_sha256(&payload);
        let streamed = compute_sha256_streaming(&file_path).unwrap();
        assert_eq!(streamed.len(), 64);
        assert!(streamed.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(streamed, in_mem);
    }

    #[test]
    fn large_over_50mb_executable_is_scanned_not_skipped() {
        let tmp = TempTestDir::new("scanner_large_52mb");
        let scanner = Scanner::new(&tmp.path().join("data"));
        let large_bat_path = tmp.path().join("pumped_ransom.bat");

        // Create a 52 MB .bat file: malicious script header + zero-byte padding (cleaned up by TempTestDir)
        {
            let mut f = File::create(&large_bat_path).unwrap();
            f.write_all(b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n")
                .unwrap();
            f.set_len(52 * 1024 * 1024).unwrap();
        }

        let report = scanner.scan_file(&large_bat_path).unwrap();
        assert_eq!(report.file_size, 52 * 1024 * 1024);
        assert_ne!(report.sha256, "skipped-too-large");
        assert_ne!(report.sha256, "skipped-non-pe-large");
        assert_eq!(report.sha256.len(), 64);
        assert!(report.sha256.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_name == "LargeFileSkipped"),
            "52 MB executable must not be skipped"
        );
        assert_eq!(report.verdict, ThreatLevel::Malicious);
        assert!(report.score >= 75);
    }
}
