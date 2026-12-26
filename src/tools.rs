use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use goblin::pe::PE;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::scanner::{is_authenticode_signed, shannon_entropy};

const IO_CHUNK_SIZE: usize = 64 * 1024;
const MAX_FULL_READ_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB cap for in-memory PE/entropy parse

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionDetail {
    pub name: String,
    pub size: u32,
    pub entropy: f64,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInspectionReport {
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub sha512: String,
    pub entropy: f64,
    pub digitally_signed: bool,
    pub is_pe: bool,
    pub is_64bit: bool,
    pub sections: Vec<SectionDetail>,
    pub import_count: usize,
}

fn normalize_windows_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

fn is_protected_system_path(path: &Path) -> Result<(), String> {
    let candidates: Vec<String> = {
        let mut list = vec![normalize_windows_path(path)];
        if let Ok(canon) = fs::canonicalize(path) {
            let norm = normalize_windows_path(&canon);
            if !list.contains(&norm) {
                list.push(norm);
            }
        }
        list
    };

    let current_exe_norm = std::env::current_exe().ok().map(|exe| {
        let canon = fs::canonicalize(&exe).unwrap_or(exe);
        normalize_windows_path(&canon)
    });

    for cand in &candidates {
        if cand.contains(r"\windows\")
            || cand.ends_with(r"\windows")
            || cand.contains(r"\program files")
            || cand.contains(r"\programdata\microsoft\")
            || cand.ends_with(r"\programdata\microsoft")
        {
            return Err(format!(
                "Güvenlik koruması: Kritik Windows sistem dizinindeki dosyalar öğütülemez ({}).",
                path.display()
            ));
        }

        if let Some(ref exe_norm) = current_exe_norm {
            if cand == exe_norm {
                return Err(
                    "Güvenlik koruması: Çalışmakta olan AegisAV yürütülebilir dosyası öğütülemez."
                        .to_string(),
                );
            }
        }
    }

    Ok(())
}

fn generate_random_tmp_name() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{}.tmp", hex::encode(bytes))
}

/// Securely overwrites a file in `passes.clamp(1, 7)` passes (alternating random bytes and zeros),
/// truncates it to 0 bytes, renames it to a random 16-char `.tmp` name in the same directory,
/// and deletes it. Returns the number of bytes shredded.
pub fn shred_file(path: &Path, passes: u8) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Dosya bilgisi alınamadı ({}): {}", path.display(), e))?;

    if meta.file_type().is_symlink() {
        return Err("Güvenlik koruması: Sembolik bağlantılar (symlink) öğütülemez.".to_string());
    }
    if meta.is_dir() {
        return Err("Güvenlik koruması: Klasörler doğrudan öğütülemez; tek bir dosya seçin.".to_string());
    }
    if !meta.is_file() {
        return Err("Yalnızca normal dosyalar öğütülebilir.".to_string());
    }

    is_protected_system_path(path)?;

    let file_size = meta.len();
    let total_passes = passes.clamp(1, 7);

    // Clear read-only flag if set so we can overwrite and remove the file cleanly
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }

    {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("Dosya yazma modunda açılamadı: {}", e))?;

        let mut buf = vec![0u8; IO_CHUNK_SIZE];
        let mut rng = rand::thread_rng();

        for pass in 0..total_passes {
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("Dosya başına dönülemedi (geçiş {}): {}", pass + 1, e))?;

            let use_random = pass % 2 == 0;
            if !use_random {
                buf.fill(0);
            }

            let mut remaining = file_size;
            while remaining > 0 {
                let to_write = (remaining as usize).min(buf.len());
                if use_random {
                    rng.fill_bytes(&mut buf[..to_write]);
                }
                file.write_all(&buf[..to_write])
                    .map_err(|e| format!("Üzerine yazma hatası (geçiş {}): {}", pass + 1, e))?;
                remaining -= to_write as u64;
            }

            file.flush()
                .map_err(|e| format!("Tampon boşaltılamadı (geçiş {}): {}", pass + 1, e))?;
            file.sync_all()
                .map_err(|e| format!("Diske senkronize edilemedi (geçiş {}): {}", pass + 1, e))?;
        }

        file.set_len(0)
            .map_err(|e| format!("Dosya 0 bayta kısaltılamadı: {}", e))?;
        file.sync_all()
            .map_err(|e| format!("Kısaltma diske senkronize edilemedi: {}", e))?;
    }

    // Rename to a random 16-char .tmp filename in the same parent directory before removing
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut renamed_path: Option<PathBuf> = None;
    for _ in 0..8 {
        let candidate = parent.join(generate_random_tmp_name());
        if !candidate.exists() {
            fs::rename(path, &candidate)
                .map_err(|e| format!("Dosya rastgele ada yeniden adlandırılamadı: {}", e))?;
            renamed_path = Some(candidate);
            break;
        }
    }

    let target_to_delete = renamed_path.unwrap_or_else(|| path.to_path_buf());
    fs::remove_file(&target_to_delete)
        .map_err(|e| format!("Dosya silinemedi: {}", e))?;

    Ok(file_size)
}

/// Inspects a file: computes SHA-256, SHA-512, Shannon entropy, Authenticode signature status,
/// and PE metadata (architecture, sections with entropy/executable flags, import count).
pub fn inspect_file(path: &Path) -> Result<FileInspectionReport, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("Dosya okunamadı ({}): {}", path.display(), e))?;

    if meta.is_dir() {
        return Err("Seçilen yol bir klasör; lütfen tek bir dosya seçin.".to_string());
    }

    let file_size = meta.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string());
    let file_path = path.to_string_lossy().to_string();

    let mut file = fs::File::open(path)
        .map_err(|e| format!("Dosya açılamadı: {}", e))?;

    let mut sha256_hasher = Sha256::new();
    let mut sha512_hasher = Sha512::new();
    let mut buf = vec![0u8; IO_CHUNK_SIZE];
    let mut in_mem_data: Vec<u8> = if file_size <= MAX_FULL_READ_BYTES {
        Vec::with_capacity(file_size as usize)
    } else {
        Vec::with_capacity(1024 * 1024)
    };

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Dosya okuma hatası: {}", e))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha256_hasher.update(chunk);
        sha512_hasher.update(chunk);

        if file_size <= MAX_FULL_READ_BYTES {
            in_mem_data.extend_from_slice(chunk);
        } else if in_mem_data.len() < 4 * 1024 * 1024 {
            let take = (4 * 1024 * 1024 - in_mem_data.len()).min(n);
            in_mem_data.extend_from_slice(&chunk[..take]);
        }
    }

    let sha256 = hex::encode(sha256_hasher.finalize());
    let sha512 = hex::encode(sha512_hasher.finalize());
    let entropy = shannon_entropy(&in_mem_data);
    let digitally_signed = is_authenticode_signed(path);

    let mut is_pe = false;
    let mut is_64bit = false;
    let mut sections = Vec::new();
    let mut import_count = 0usize;

    if file_size <= MAX_FULL_READ_BYTES
        && in_mem_data.len() >= 64
        && &in_mem_data[0..2] == b"MZ"
    {
        if let Ok(pe) = PE::parse(&in_mem_data) {
            const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
            is_pe = true;
            is_64bit = pe.is_64;
            import_count = pe.imports.len();

            for sec in &pe.sections {
                let name = sec
                    .name()
                    .unwrap_or("")
                    .trim_end_matches('\0')
                    .to_string();
                let start = sec.pointer_to_raw_data as usize;
                let size = sec.size_of_raw_data;
                let sec_entropy = if start < in_mem_data.len() && size > 0 {
                    let end = (start + size as usize).min(in_mem_data.len());
                    shannon_entropy(&in_mem_data[start..end])
                } else {
                    0.0
                };
                let executable = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                sections.push(SectionDetail {
                    name,
                    size,
                    entropy: sec_entropy,
                    executable,
                });
            }
        }
    }

    Ok(FileInspectionReport {
        file_path,
        file_name,
        file_size,
        sha256,
        sha512,
        entropy,
        digitally_signed,
        is_pe,
        is_64bit,
        sections,
        import_count,
    })
}

#[derive(Debug, Clone)]
pub struct VirusTotalReport {
    pub sha256: String,
    pub found: bool,
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub total_engines: u64,
    pub threat_label: Option<String>,
    pub permalink: String,
}

/// Parses a VirusTotal API v3 `/api/v3/files/{sha256}` JSON response body.
pub fn parse_virustotal_json(sha256: &str, body: &str) -> Result<VirusTotalReport, String> {
    let sha256_lower = sha256.trim().to_ascii_lowercase();
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| format!("VirusTotal JSON ayrıştırma hatası: {}", e))?;

    let attrs = v
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or_else(|| "VirusTotal yanıtında 'data.attributes' alanı bulunamadı.".to_string())?;

    let stats = attrs
        .get("last_analysis_stats")
        .ok_or_else(|| {
            "VirusTotal yanıtında 'last_analysis_stats' alanı bulunamadı.".to_string()
        })?;

    let malicious = stats.get("malicious").and_then(|x| x.as_u64()).unwrap_or(0);
    let suspicious = stats.get("suspicious").and_then(|x| x.as_u64()).unwrap_or(0);
    let harmless = stats.get("harmless").and_then(|x| x.as_u64()).unwrap_or(0);
    let undetected = stats.get("undetected").and_then(|x| x.as_u64()).unwrap_or(0);
    let total_engines = malicious + suspicious + harmless + undetected;

    let threat_label = attrs
        .get("popular_threat_classification")
        .and_then(|ptc| ptc.get("suggested_threat_label"))
        .and_then(|s| s.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let permalink = format!("https://www.virustotal.com/gui/file/{}", sha256_lower);

    Ok(VirusTotalReport {
        sha256: sha256_lower,
        found: true,
        malicious,
        suspicious,
        harmless,
        undetected,
        total_engines,
        threat_label,
        permalink,
    })
}

/// Privacy-first VirusTotal API v3 hash reputation lookup.
/// ONLY queries the 64-char hex SHA-256 digest — never uploads file contents.
pub fn lookup_virustotal_hash(sha256: &str, api_key: &str) -> Result<VirusTotalReport, String> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err("Ayarlar sekmesinden ücretsiz VirusTotal API anahtarı girin.".to_string());
    }

    let hash = sha256.trim().to_ascii_lowercase();
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Geçersiz SHA-256 hash formatı (64 karakterlik hex bekleniyor).".to_string());
    }

    let url = format!("https://www.virustotal.com/api/v3/files/{}", hash);
    let permalink = format!("https://www.virustotal.com/gui/file/{}", hash);

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(12))
        .build();

    match agent.get(&url).set("x-apikey", key).call() {
        Ok(resp) => {
            let body = resp
                .into_string()
                .map_err(|e| format!("VirusTotal yanıtı okunamadı: {}", e))?;
            parse_virustotal_json(&hash, &body)
        }
        Err(ureq::Error::Status(404, _)) => Ok(VirusTotalReport {
            sha256: hash,
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            total_engines: 0,
            threat_label: None,
            permalink,
        }),
        Err(ureq::Error::Status(401 | 403, _)) => {
            Err("VirusTotal API anahtarı geçersiz veya yetkisiz (HTTP 401/403).".to_string())
        }
        Err(ureq::Error::Status(429, _)) => {
            Err("VirusTotal API hız limiti aşıldı (HTTP 429). Kısa süre sonra tekrar deneyin.".to_string())
        }
        Err(ureq::Error::Status(code, _)) => {
            Err(format!("VirusTotal HTTP {} hatası döndürdü.", code))
        }
        Err(ureq::Error::Transport(e)) => {
            Err(format!("VirusTotal bağlantı hatası: {}", e))
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB ({} bayt)", b / GB, bytes)
    } else if b >= MB {
        format!("{:.2} MB ({} bayt)", b / MB, bytes)
    } else if b >= KB {
        format!("{:.1} KB ({} bayt)", b / KB, bytes)
    } else {
        format!("{} bayt", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn shred_file_destroys_temp_file_and_refuses_system_paths() {
        let tmp = TempTestDir::new("tools_shred");
        let target = tmp.path().join("secret.dat");
        let payload = vec![0x5Au8; 4096];
        fs::write(&target, &payload).unwrap();

        let shredded = shred_file(&target, 3).unwrap();
        assert_eq!(shredded, payload.len() as u64);
        assert!(!target.exists());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

        // Protected Windows system path must be refused
        let sys_cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        let err = shred_file(sys_cmd, 1).unwrap_err();
        assert!(
            err.contains("Güvenlik koruması"),
            "expected security protection error, got: {}",
            err
        );
    }

    #[test]
    fn inspect_file_returns_valid_sha256_and_sha512() {
        let tmp = TempTestDir::new("tools_inspect");
        let sample = tmp.path().join("inspect_me.txt");
        let data = b"AegisAV file inspection unit test content";
        fs::write(&sample, data).unwrap();

        let report = inspect_file(&sample).unwrap();
        assert_eq!(report.file_size, data.len() as u64);
        assert_eq!(report.sha256.len(), 64);
        assert!(report.sha256.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(report.sha512.len(), 128);
        assert!(report.sha512.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!report.is_pe);
        assert!(report.entropy > 0.0 && report.entropy <= 8.0);
    }

    #[test]
    fn parse_virustotal_json_extracts_stats_and_threat_label() {
        let sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let sample_json = r#"{
            "data": {
                "id": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "type": "file",
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 64,
                        "suspicious": 2,
                        "harmless": 0,
                        "undetected": 6
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.eicar/test"
                    }
                }
            }
        }"#;

        let rep = parse_virustotal_json(sha, sample_json).unwrap();
        assert!(rep.found);
        assert_eq!(rep.sha256, sha);
        assert_eq!(rep.malicious, 64);
        assert_eq!(rep.suspicious, 2);
        assert_eq!(rep.harmless, 0);
        assert_eq!(rep.undetected, 6);
        assert_eq!(rep.total_engines, 72);
        assert_eq!(rep.threat_label.as_deref(), Some("trojan.eicar/test"));
        assert_eq!(
            rep.permalink,
            format!("https://www.virustotal.com/gui/file/{}", sha)
        );
    }
}
