use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserExtension {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub path: String,
    pub permissions: Vec<String>,
    pub risk_reasons: Vec<String>,
    pub risk_score: u32,
    pub risk_level: String,
}

/// Scans installed Chrome, Edge, and Brave extensions and evaluates permission risks.
pub fn audit_browser_extensions() -> Vec<BrowserExtension> {
    let local_app_data = dirs::data_local_dir()
        .or_else(|| std::env::var("LOCALAPPDATA").ok().map(PathBuf::from));

    let Some(base) = local_app_data else {
        return Vec::new();
    };

    let browser_roots: [(&str, PathBuf); 3] = [
        (
            "Chrome",
            base.join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ),
        (
            "Edge",
            base.join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ),
        (
            "Brave",
            base.join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ),
    ];

    let mut results = Vec::new();

    for (browser_name, ext_root) in browser_roots {
        if !ext_root.is_dir() {
            continue;
        }

        let entries = match fs::read_dir(&ext_root) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let ext_dir = entry.path();
            if !ext_dir.is_dir() {
                continue;
            }
            let ext_id = match ext_dir.file_name().and_then(|n| n.to_str()) {
                Some(id) if !id.eq_ignore_ascii_case("Temp") => id.to_string(),
                _ => continue,
            };

            let Some((ver_name, ver_dir)) = find_latest_version_dir(&ext_dir) else {
                continue;
            };

            if let Some(ext) = parse_extension(browser_name, &ext_id, &ver_name, &ver_dir) {
                results.push(ext);
            }
        }
    }

    // Highest risk first, then browser and name alphabetically
    results.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.browser.cmp(&b.browser))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    results
}

fn find_latest_version_dir(ext_dir: &Path) -> Option<(String, PathBuf)> {
    let entries = fs::read_dir(ext_dir).ok()?;
    let mut versions: Vec<(String, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join("manifest.json").is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                versions.push((name.to_string(), path));
            }
        }
    }

    versions.sort_by(|a, b| compare_versions(&a.0, &b.0));
    versions.pop()
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.split(|c: char| c == '.' || c == '_')
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let pa = parse_parts(a);
    let pb = parse_parts(b);
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    a.cmp(b)
}

fn parse_extension(
    browser: &str,
    id: &str,
    ver_folder: &str,
    ver_dir: &Path,
) -> Option<BrowserExtension> {
    let manifest_path = ver_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).ok()?;
    let cleaned = raw.trim_start_matches('\u{feff}');
    let manifest: Value = serde_json::from_str(cleaned).ok()?;

    let default_locale = manifest
        .get("default_locale")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let raw_name = manifest
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(id)
        .trim();

    let name = resolve_localized_name(raw_name, ver_dir, default_locale.as_deref())
        .unwrap_or_else(|| raw_name.to_string());

    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or(ver_folder)
        .to_string();

    let mut permissions: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for field in ["permissions", "optional_permissions", "host_permissions"] {
        if let Some(arr) = manifest.get(field).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if seen.insert(s.to_string()) {
                        permissions.push(s.to_string());
                    }
                }
            }
        }
    }

    let (risk_score, risk_reasons) = evaluate_permissions(&permissions);
    let risk_level = if risk_score >= 60 {
        "Yüksek".to_string()
    } else if risk_score >= 30 {
        "Orta".to_string()
    } else {
        "Düşük".to_string()
    };

    Some(BrowserExtension {
        browser: browser.to_string(),
        id: id.to_string(),
        name,
        version,
        path: ver_dir.to_string_lossy().to_string(),
        permissions,
        risk_reasons,
        risk_score,
        risk_level,
    })
}

fn resolve_localized_name(
    raw_name: &str,
    ver_dir: &Path,
    default_locale: Option<&str>,
) -> Option<String> {
    if !(raw_name.starts_with("__MSG_") && raw_name.ends_with("__") && raw_name.len() > 8) {
        return None;
    }
    let key = &raw_name[6..raw_name.len() - 2];

    let mut candidate_locales: Vec<&str> = vec!["en", "tr", "en_US", "en_GB"];
    if let Some(def) = default_locale {
        if !candidate_locales.contains(&def) {
            candidate_locales.push(def);
        }
    }

    for loc in candidate_locales {
        let msg_path = ver_dir.join("_locales").join(loc).join("messages.json");
        let Ok(raw) = fs::read_to_string(&msg_path) else {
            continue;
        };
        let cleaned = raw.trim_start_matches('\u{feff}');
        let Ok(json) = serde_json::from_str::<Value>(cleaned) else {
            continue;
        };
        let Some(obj) = json.as_object() else {
            continue;
        };

        // Exact key lookup first, then case-insensitive fallback (per Chrome i18n spec)
        let entry = obj.get(key).or_else(|| {
            obj.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        });

        if let Some(msg) = entry
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
        {
            let trimmed = msg.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    None
}

fn evaluate_permissions(permissions: &[String]) -> (u32, Vec<String>) {
    let mut score: u32 = 0;
    let mut reasons: Vec<String> = Vec::new();

    let has_all_urls = permissions.iter().any(|p| {
        matches!(
            p.as_str(),
            "<all_urls>" | "http://*/*" | "https://*/*" | "*://*/*"
        )
    });
    if has_all_urls {
        score += 25;
        reasons.push("Tüm web sitelerine erişim".to_string());
    }

    if permissions.iter().any(|p| p == "cookies") {
        score += 20;
        reasons.push("Tarayıcı çerezlerine erişim".to_string());
    }

    if permissions.iter().any(|p| p == "nativeMessaging") {
        score += 25;
        reasons.push("Yerel sistem programlarıyla iletişim".to_string());
    }

    if permissions.iter().any(|p| p == "debugger") {
        score += 35;
        reasons.push("Tarayıcı hata ayıklama (Chrome Debugger) yetkisi".to_string());
    }

    if permissions.iter().any(|p| p == "proxy") {
        score += 25;
        reasons.push("Ağ trafiğini proxy üzerinden yönlendirme".to_string());
    }

    if permissions
        .iter()
        .any(|p| p == "webRequestBlocking" || p == "declarativeNetRequest")
    {
        score += 15;
        reasons.push("Ağ isteklerini değiştirme/engelleme".to_string());
    }

    if permissions.iter().any(|p| p == "clipboardRead") {
        score += 15;
        reasons.push("Pano okuma yetkisi".to_string());
    }

    (score.min(100), reasons)
}
