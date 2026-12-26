use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

const CACHE_FILE_NAME: &str = "scan_cache.tsv";
const MAX_CACHE_ENTRIES: usize = 500_000;

/// Smart In-Memory & Persistent Clean-File Scan Cache.
/// Maps `lowercase_path -> (file_size, mtime_unix_secs)`.
/// Persisted compactly at `data_dir/scan_cache.tsv` and automatically invalidated
/// whenever the signature or YARA rule database fingerprint changes.
#[derive(Debug, Clone)]
pub struct ScanCache {
    db_fingerprint: String,
    entries: HashMap<String, (u64, u64)>,
}

impl ScanCache {
    pub fn compute_fingerprint(sig_count: usize, yara_count: usize) -> String {
        format!("v1-sig:{}-yara:{}", sig_count, yara_count)
    }

    fn cache_path(data_dir: &Path) -> PathBuf {
        data_dir.join(CACHE_FILE_NAME)
    }

    fn normalize_key(path: &Path) -> String {
        path.to_string_lossy().to_lowercase()
    }

    pub fn load(data_dir: &Path, expected_fp: &str) -> Self {
        let path = Self::cache_path(data_dir);
        let Ok(file) = File::open(&path) else {
            return Self {
                db_fingerprint: expected_fp.to_string(),
                entries: HashMap::new(),
            };
        };

        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut first_line = String::new();
        if reader.read_line(&mut first_line).is_err() {
            return Self {
                db_fingerprint: expected_fp.to_string(),
                entries: HashMap::new(),
            };
        }

        let expected_header = format!("#FP:{}", expected_fp);
        if first_line.trim_end_matches(&['\r', '\n'][..]) != expected_header {
            return Self {
                db_fingerprint: expected_fp.to_string(),
                entries: HashMap::new(),
            };
        }

        let mut entries = HashMap::with_capacity(16_384);
        let mut line = String::new();
        while entries.len() < MAX_CACHE_ENTRIES {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut parts = trimmed.splitn(3, '\t');
                    let (Some(size_s), Some(mtime_s), Some(path_s)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    if let (Ok(size), Ok(mtime)) = (size_s.parse::<u64>(), mtime_s.parse::<u64>()) {
                        if !path_s.is_empty() {
                            entries.insert(path_s.to_string(), (size, mtime));
                        }
                    }
                }
                Err(_) => break,
            }
        }

        Self {
            db_fingerprint: expected_fp.to_string(),
            entries,
        }
    }

    pub fn is_clean_cached(&self, path: &Path, size: u64, mtime_secs: u64) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let key = Self::normalize_key(path);
        matches!(self.entries.get(&key), Some(&(s, m)) if s == size && m == mtime_secs)
    }

    pub fn insert_clean(&mut self, path: &Path, size: u64, mtime_secs: u64) {
        let key = Self::normalize_key(path);
        if key.is_empty() || key.contains('\t') || key.contains('\n') || key.contains('\r') {
            return;
        }
        if self.entries.len() < MAX_CACHE_ENTRIES || self.entries.contains_key(&key) {
            self.entries.insert(key, (size, mtime_secs));
        }
    }

    pub fn save(&self, data_dir: &Path) {
        let _ = fs::create_dir_all(data_dir);
        let final_path = Self::cache_path(data_dir);
        let tmp_path = data_dir.join(format!("{}.tmp", CACHE_FILE_NAME));

        let Ok(file) = File::create(&tmp_path) else {
            return;
        };
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        if writeln!(writer, "#FP:{}", self.db_fingerprint).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        for (path_key, &(size, mtime)) in &self.entries {
            if writeln!(writer, "{}\t{}\t{}", size, mtime, path_key).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return;
            }
        }
        if writer.flush().is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        drop(writer);

        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&final_path);
            if fs::rename(&tmp_path, &final_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
            }
        }
    }

    #[allow(dead_code)]
    pub fn clear(data_dir: &Path) -> Result<(), String> {
        let final_path = Self::cache_path(data_dir);
        if final_path.exists() {
            fs::remove_file(&final_path)
                .map_err(|e| format!("Tarama önbelleği silinemedi: {}", e))?;
        }
        let tmp_path = data_dir.join(format!("{}.tmp", CACHE_FILE_NAME));
        if tmp_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn entry_count(data_dir: &Path) -> usize {
        let path = Self::cache_path(data_dir);
        let Ok(file) = File::open(&path) else {
            return 0;
        };
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut first_line = String::new();
        if reader.read_line(&mut first_line).is_err() || !first_line.starts_with("#FP:") {
            return 0;
        }
        let mut count = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if !line.trim().is_empty() {
                        count += 1;
                    }
                }
                Err(_) => break,
            }
        }
        count
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("aegisav_cache_{}_{}", prefix, uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("failed to create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn save_load_roundtrip_and_clear() {
        let tmp = TempDir::new("roundtrip");
        let fp = ScanCache::compute_fingerprint(150, 2400);

        let mut cache = ScanCache::load(tmp.path(), &fp);
        assert!(cache.is_empty());

        let file_a = Path::new(r"C:\Users\Demo\AppData\Clean.dll");
        let file_b = Path::new(r"D:\Games\Assets\texture.pak");
        cache.insert_clean(file_a, 12_345, 1_700_000_001);
        cache.insert_clean(file_b, 999_888, 1_700_000_002);
        cache.save(tmp.path());

        assert_eq!(ScanCache::entry_count(tmp.path()), 2);

        let loaded = ScanCache::load(tmp.path(), &fp);
        assert_eq!(loaded.len(), 2);
        // Case-insensitive lookup on Windows paths
        assert!(loaded.is_clean_cached(
            Path::new(r"c:\users\demo\appdata\clean.dll"),
            12_345,
            1_700_000_001
        ));
        assert!(loaded.is_clean_cached(file_b, 999_888, 1_700_000_002));
        // Modified size or mtime must miss
        assert!(!loaded.is_clean_cached(file_a, 12_346, 1_700_000_001));
        assert!(!loaded.is_clean_cached(file_a, 12_345, 1_700_000_099));

        ScanCache::clear(tmp.path()).unwrap();
        assert_eq!(ScanCache::entry_count(tmp.path()), 0);
        let after_clear = ScanCache::load(tmp.path(), &fp);
        assert!(after_clear.is_empty());
    }

    #[test]
    fn fingerprint_mismatch_invalidates_cache() {
        let tmp = TempDir::new("fp_invalidation");
        let fp_old = ScanCache::compute_fingerprint(100, 1000);
        let fp_new = ScanCache::compute_fingerprint(100, 2500);
        assert_ne!(fp_old, fp_new);

        let mut cache = ScanCache::load(tmp.path(), &fp_old);
        let sample = Path::new(r"C:\Program Files\App\helper.exe");
        cache.insert_clean(sample, 4096, 1_710_000_000);
        cache.save(tmp.path());

        // Loading with updated fingerprint must return an empty fresh cache
        let invalidated = ScanCache::load(tmp.path(), &fp_new);
        assert!(invalidated.is_empty());
        assert!(!invalidated.is_clean_cached(sample, 4096, 1_710_000_000));
    }
}
