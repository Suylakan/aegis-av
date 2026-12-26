use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;

const YARA_FORGE_CORE_URL: &str =
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const YARA_DIR_NAME: &str = "yara";
const YARA_SOURCE_FILE: &str = "yara-forge-core.yar";
const YARA_COMPILED_FILE: &str = "yara-forge-core.compiled";
const YARA_ENCRYPTED_DB_FILE: &str = "yara-forge-core.aydb";
const YARA_CUSTOM_SOURCE_FILE: &str = "custom_rules.aysrc";
const YARA_KEY_FILE: &str = "yara.key";
const AYDB_MAGIC: &[u8; 5] = b"AYDB\x01";
const AYSRC_MAGIC: &[u8; 5] = b"AYSR\x01";
const CUSTOM_TEST_MAX_BYTES: u64 = 25 * 1024 * 1024;

pub struct YaraEngine;

impl YaraEngine {
    pub fn source_path(data_dir: &Path) -> PathBuf {
        data_dir.join(YARA_DIR_NAME).join(YARA_SOURCE_FILE)
    }

    pub fn compiled_path(data_dir: &Path) -> PathBuf {
        data_dir.join(YARA_DIR_NAME).join(YARA_COMPILED_FILE)
    }

    pub fn encrypted_db_path(data_dir: &Path) -> PathBuf {
        data_dir.join(YARA_DIR_NAME).join(YARA_ENCRYPTED_DB_FILE)
    }

    pub fn custom_source_path(data_dir: &Path) -> PathBuf {
        data_dir.join(YARA_DIR_NAME).join(YARA_CUSTOM_SOURCE_FILE)
    }

    fn key_path(data_dir: &Path) -> PathBuf {
        data_dir.join(YARA_DIR_NAME).join(YARA_KEY_FILE)
    }

    fn load_or_create_key(data_dir: &Path) -> Result<[u8; 32], String> {
        let yara_dir = data_dir.join(YARA_DIR_NAME);
        fs::create_dir_all(&yara_dir)
            .map_err(|e| format!("YARA dizini oluşturulamadı: {}", e))?;

        let key_path = Self::key_path(data_dir);
        if key_path.exists() {
            if let Ok(bytes) = fs::read(&key_path) {
                if bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    return Ok(arr);
                }
            }
        }

        let mut arr = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut arr);
        fs::write(&key_path, arr)
            .map_err(|e| format!("YARA veritabanı anahtarı yazılamadı: {}", e))?;
        Ok(arr)
    }

    fn read_key(data_dir: &Path) -> Option<[u8; 32]> {
        let bytes = fs::read(Self::key_path(data_dir)).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Some(arr)
    }

    /// Saves compiled YARA-X rules encrypted with AES-256-GCM so host AV engines (e.g. Windows
    /// Defender) do not false-positive on literal malware byte patterns inside our YARA rule DB.
    fn save_encrypted_rules(data_dir: &Path, rules: &yara_x::Rules) -> Result<(), String> {
        let serialized = rules
            .serialize()
            .map_err(|e| format!("Derlenmiş YARA kuralları serileştirilemedi: {}", e))?;

        let key = Self::load_or_create_key(data_dir)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| format!("YARA şifreleme motoru başlatılamadı: {}", e))?;

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, serialized.as_ref())
            .map_err(|e| format!("YARA veritabanı şifrelenemedi: {}", e))?;

        // Format: [5-byte magic "AYDB\x01"][12-byte nonce][AES-256-GCM ciphertext]
        let mut blob = Vec::with_capacity(AYDB_MAGIC.len() + 12 + ciphertext.len());
        blob.extend_from_slice(AYDB_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let yara_dir = data_dir.join(YARA_DIR_NAME);
        fs::create_dir_all(&yara_dir)
            .map_err(|e| format!("YARA dizini oluşturulamadı: {}", e))?;

        let db_path = Self::encrypted_db_path(data_dir);
        let tmp_path = yara_dir.join("yara-forge-core.aydb.tmp");
        fs::write(&tmp_path, &blob)
            .map_err(|e| format!("Şifreli YARA veritabanı yazılamadı: {}", e))?;
        let _ = fs::remove_file(&db_path);
        fs::rename(&tmp_path, &db_path)
            .map_err(|e| format!("Şifreli YARA veritabanı taşınamadı: {}", e))?;

        // Clean up any legacy plaintext files so Defender never flags them.
        let _ = fs::remove_file(Self::source_path(data_dir));
        let _ = fs::remove_file(Self::compiled_path(data_dir));
        Ok(())
    }

    fn load_encrypted_rules(data_dir: &Path) -> Option<yara_x::Rules> {
        let db_path = Self::encrypted_db_path(data_dir);
        let blob = fs::read(&db_path).ok()?;
        let header_len = AYDB_MAGIC.len() + 12;
        if blob.len() <= header_len || &blob[..AYDB_MAGIC.len()] != AYDB_MAGIC {
            return None;
        }
        let key = Self::read_key(data_dir)?;
        let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
        let nonce = Nonce::from_slice(&blob[AYDB_MAGIC.len()..header_len]);
        let plaintext = cipher.decrypt(nonce, &blob[header_len..]).ok()?;
        yara_x::Rules::deserialize(&plaintext).ok()
    }

    /// Downloads the official YARA Forge Core ruleset zip from GitHub, extracts the `.yar` file
    /// in memory, compiles it with `yara_x::Compiler` (tolerating individual incompatible rules),
    /// saves the compiled rules AES-256-GCM encrypted to `data_dir/yara/yara-forge-core.aydb`,
    /// and returns the compiled `Arc<yara_x::Rules>` alongside the rule count.
    pub fn download_and_compile_yara_forge(
        data_dir: &Path,
    ) -> Result<(Arc<yara_x::Rules>, usize), String> {
        let yara_dir = data_dir.join(YARA_DIR_NAME);
        fs::create_dir_all(&yara_dir)
            .map_err(|e| format!("YARA dizini oluşturulamadı: {}", e))?;

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(90))
            .build();

        let resp = agent
            .get(YARA_FORGE_CORE_URL)
            .call()
            .map_err(|e| format!("YARA Forge Core indirilemedi: {}", e))?;

        let mut zip_bytes = Vec::new();
        resp.into_reader()
            .take(100 * 1024 * 1024) // 100 MB safety cap
            .read_to_end(&mut zip_bytes)
            .map_err(|e| format!("YARA Forge arşivi okunamadı: {}", e))?;

        let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
            .map_err(|e| format!("YARA Forge ZIP arşivi açılamadı: {}", e))?;

        let mut yar_source = String::new();
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| format!("ZIP girdisi okunamadı: {}", e))?;
            if !entry.is_file() {
                continue;
            }
            let name_lower = entry.name().to_ascii_lowercase();
            if name_lower.ends_with(".yar") || name_lower.ends_with(".yara") {
                entry
                    .read_to_string(&mut yar_source)
                    .map_err(|e| format!("YARA kural dosyası çıkarılamadı: {}", e))?;
                break;
            }
        }

        if yar_source.trim().is_empty() {
            return Err("YARA Forge arşivinde geçerli .yar dosyası bulunamadı.".to_string());
        }

        let rules = compile_yara_source(&yar_source)?;
        let count = rules.iter().count();
        if count == 0 {
            return Err("Hiçbir YARA kuralı derlenemedi.".to_string());
        }

        Self::save_encrypted_rules(data_dir, &rules)?;

        Ok((Arc::new(rules), count))
    }

    /// Loads pre-compiled YARA-X rules from the AES-256-GCM encrypted database
    /// `data_dir/yara/yara-forge-core.aydb` for fast startup. Falls back to migrating legacy
    /// plaintext `.compiled` or `.yar` files if present.
    pub fn load(data_dir: &Path) -> Option<Arc<yara_x::Rules>> {
        if let Some(rules) = Self::load_encrypted_rules(data_dir) {
            if rules.iter().next().is_some() {
                return Some(Arc::new(rules));
            }
        }

        // Legacy fallback 1: plaintext .compiled file
        let compiled_path = Self::compiled_path(data_dir);
        if let Ok(bytes) = fs::read(&compiled_path) {
            if let Ok(rules) = yara_x::Rules::deserialize(&bytes) {
                if rules.iter().next().is_some() {
                    let _ = Self::save_encrypted_rules(data_dir, &rules);
                    return Some(Arc::new(rules));
                }
            }
        }

        // Legacy fallback 2: plaintext .yar source file
        let source_path = Self::source_path(data_dir);
        if let Ok(source) = fs::read_to_string(&source_path) {
            if let Ok(rules) = compile_yara_source(&source) {
                if rules.iter().next().is_some() {
                    let _ = Self::save_encrypted_rules(data_dir, &rules);
                    return Some(Arc::new(rules));
                }
            }
        }

        None
    }

    /// Returns the number of rules in a compiled `yara_x::Rules` set.
    pub fn rule_count(rules: &yara_x::Rules) -> usize {
        rules.iter().count()
    }

    /// Creates a reusable YARA-X scanner configured with a 250ms per-file timeout.
    pub fn new_scanner(rules: &yara_x::Rules) -> yara_x::Scanner<'_> {
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(Duration::from_millis(250));
        scanner
    }

    /// Scans raw file bytes using an existing reusable YARA-X scanner,
    /// returning up to 5 matching rule identifiers.
    pub fn scan_bytes_with_scanner(scanner: &mut yara_x::Scanner<'_>, data: &[u8]) -> Vec<String> {
        match scanner.scan(data) {
            Ok(results) => results
                .matching_rules()
                .take(5)
                .map(|r| r.identifier().to_string())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Scans raw file bytes against compiled YARA-X rules with a 250ms timeout,
    /// returning up to 5 matching rule identifiers.
    pub fn scan_bytes(rules: &yara_x::Rules, data: &[u8]) -> Vec<String> {
        let mut scanner = Self::new_scanner(rules);
        Self::scan_bytes_with_scanner(&mut scanner, data)
    }

    /// Compiles user-provided YARA rule text with `new_configured_compiler()` and
    /// returns `(rules, rule_count)` or a clean Turkish error with compiler details.
    pub fn compile_custom_source(source: &str) -> Result<(yara_x::Rules, usize), String> {
        if source.trim().is_empty() {
            return Err("YARA kural metni boş olamaz.".to_string());
        }

        let mut compiler = new_configured_compiler();
        compiler
            .add_source(source)
            .map_err(|e| format!("YARA kuralı derlenemedi: {}", e))?;

        let rules = compiler.build();
        let count = rules.iter().count();
        if count == 0 {
            return Err(
                "Geçerli bir YARA kuralı bulunamadı (en az 1 kural tanımlayın).".to_string(),
            );
        }

        Ok((rules, count))
    }

    /// Validates/compiles user-provided YARA rule text and stores it AES-256-GCM encrypted
    /// at `data_dir/yara/custom_rules.aysrc` reusing `yara.key` so host AV engines never
    /// quarantine custom YARA rules.
    pub fn save_custom_source_encrypted(data_dir: &Path, source: &str) -> Result<usize, String> {
        let (_rules, count) = Self::compile_custom_source(source)?;

        let key = Self::load_or_create_key(data_dir)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| format!("YARA şifreleme motoru başlatılamadı: {}", e))?;

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, source.as_bytes())
            .map_err(|e| format!("Özel YARA kuralları şifrelenemedi: {}", e))?;

        // Format: [5-byte magic "AYSR\x01"][12-byte nonce][AES-256-GCM ciphertext]
        let mut blob = Vec::with_capacity(AYSRC_MAGIC.len() + 12 + ciphertext.len());
        blob.extend_from_slice(AYSRC_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let yara_dir = data_dir.join(YARA_DIR_NAME);
        fs::create_dir_all(&yara_dir)
            .map_err(|e| format!("YARA dizini oluşturulamadı: {}", e))?;

        let dst_path = Self::custom_source_path(data_dir);
        let tmp_path = yara_dir.join("custom_rules.aysrc.tmp");
        fs::write(&tmp_path, &blob)
            .map_err(|e| format!("Şifreli özel YARA kuralları yazılamadı: {}", e))?;
        let _ = fs::remove_file(&dst_path);
        fs::rename(&tmp_path, &dst_path)
            .map_err(|e| format!("Şifreli özel YARA kuralları taşınamadı: {}", e))?;

        Ok(count)
    }

    /// Loads and decrypts saved custom YARA rule text from `data_dir/yara/custom_rules.aysrc`.
    pub fn load_custom_source_encrypted(data_dir: &Path) -> Option<String> {
        let src_path = Self::custom_source_path(data_dir);
        let blob = fs::read(&src_path).ok()?;
        let header_len = AYSRC_MAGIC.len() + 12;
        if blob.len() <= header_len || &blob[..AYSRC_MAGIC.len()] != AYSRC_MAGIC {
            return None;
        }
        let key = Self::read_key(data_dir)?;
        let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
        let nonce = Nonce::from_slice(&blob[AYSRC_MAGIC.len()..header_len]);
        let plaintext = cipher.decrypt(nonce, &blob[header_len..]).ok()?;
        String::from_utf8(plaintext).ok()
    }

    /// Compiles custom YARA rule text, reads `file_path` (up to 25 MB), runs
    /// `YaraEngine::scan_bytes(&rules, &data)`, and returns `(rule_count, matches)`.
    pub fn test_custom_rule_on_file(
        source: &str,
        file_path: &Path,
    ) -> Result<(usize, Vec<String>), String> {
        let (rules, rule_count) = Self::compile_custom_source(source)?;

        let file = fs::File::open(file_path)
            .map_err(|e| format!("Test dosyası açılamadı: {}", e))?;
        let mut data = Vec::new();
        file.take(CUSTOM_TEST_MAX_BYTES)
            .read_to_end(&mut data)
            .map_err(|e| format!("Test dosyası okunamadı: {}", e))?;

        let matches = Self::scan_bytes(&rules, &data);
        Ok((rule_count, matches))
    }
}

fn new_configured_compiler<'a>() -> yara_x::Compiler<'a> {
    let mut compiler = yara_x::Compiler::new();
    compiler
        .relaxed_re_syntax(true)
        .error_on_slow_pattern(false)
        .error_on_slow_loop(false)
        .ignore_module("cuckoo")
        .ignore_module("magic")
        .ignore_module("vt");
    compiler
}

fn compile_yara_source(source: &str) -> Result<yara_x::Rules, String> {
    // Fast path: compile the entire YARA Forge Core ruleset in one pass.
    let mut compiler = new_configured_compiler();
    if compiler.add_source(source).is_ok() {
        return Ok(compiler.build());
    }

    // Fallback path: isolate and skip any individual incompatible rules while keeping all valid ones.
    let (imports_header, blocks) = split_yara_blocks(source);
    if blocks.is_empty() {
        return Err("YARA kaynak dosyası ayrıştırılamadı.".to_string());
    }

    let mut valid_blocks: Vec<&str> = Vec::with_capacity(blocks.len());
    collect_valid_blocks(&imports_header, &blocks, &mut valid_blocks);

    if valid_blocks.is_empty() {
        return Err("YARA kurallarının hiçbiri yara-x ile derlenemedi.".to_string());
    }

    let mut final_compiler = new_configured_compiler();
    let mut combined = String::with_capacity(source.len());
    combined.push_str(&imports_header);
    combined.push('\n');
    for block in valid_blocks {
        combined.push_str(block);
        combined.push('\n');
    }

    final_compiler
        .add_source(combined.as_str())
        .map_err(|e| format!("YARA kuralları derlenirken hata oluştu: {}", e))?;

    Ok(final_compiler.build())
}

fn collect_valid_blocks<'a>(
    imports_header: &str,
    blocks: &[&'a str],
    out: &mut Vec<&'a str>,
) {
    if blocks.is_empty() {
        return;
    }

    let mut chunk = String::new();
    chunk.push_str(imports_header);
    chunk.push('\n');
    for b in blocks {
        chunk.push_str(b);
        chunk.push('\n');
    }

    let mut test_compiler = new_configured_compiler();
    if test_compiler.add_source(chunk.as_str()).is_ok() {
        out.extend_from_slice(blocks);
        return;
    }

    if blocks.len() == 1 {
        // Skip this single incompatible rule.
        return;
    }

    let mid = blocks.len() / 2;
    collect_valid_blocks(imports_header, &blocks[..mid], out);
    collect_valid_blocks(imports_header, &blocks[mid..], out);
}

fn split_yara_blocks(source: &str) -> (String, Vec<&str>) {
    let mut imports = String::new();
    let mut rule_starts: Vec<usize> = Vec::new();
    let mut offset = 0usize;

    for line in source.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("import ") {
            imports.push_str(trimmed);
            if !imports.ends_with('\n') {
                imports.push('\n');
            }
        } else if line.starts_with("rule ")
            || line.starts_with("private rule ")
            || line.starts_with("global rule ")
        {
            rule_starts.push(offset);
        }
        offset += line.len();
    }

    let mut blocks = Vec::with_capacity(rule_starts.len());
    for (idx, &start) in rule_starts.iter().enumerate() {
        let end = rule_starts.get(idx + 1).copied().unwrap_or(source.len());
        let slice = source[start..end].trim();
        if !slice.is_empty() {
            blocks.push(slice);
        }
    }

    (imports, blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_yara_rule_compiles_and_matches_bytes() {
        let rule_src = r#"
rule Aegis_Unit_Test_Rule
{
    strings:
        $marker = "AEGIS_UNIT_TEST_SIGNATURE_42" ascii
    condition:
        $marker
}
"#;
        let (rules, count) = YaraEngine::compile_custom_source(rule_src)
            .expect("valid YARA rule should compile");
        assert_eq!(count, 1);

        let matching_payload = b"prefix AEGIS_UNIT_TEST_SIGNATURE_42 suffix";
        let hits = YaraEngine::scan_bytes(&rules, matching_payload);
        assert_eq!(hits, vec!["Aegis_Unit_Test_Rule".to_string()]);

        let clean_payload = b"completely harmless content";
        let clean_hits = YaraEngine::scan_bytes(&rules, clean_payload);
        assert!(clean_hits.is_empty());
    }

    #[test]
    fn custom_yara_invalid_syntax_returns_err() {
        let bad_src = r#"
rule Broken_Syntax_Rule
{
    strings:
        $s = "unterminated
    condition:
        $s
}
"#;
        let result = YaraEngine::compile_custom_source(bad_src);
        assert!(result.is_err());
    }
}
