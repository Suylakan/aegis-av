use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::Utc;
use rand::RngCore;
use uuid::Uuid;

use crate::models::{QuarantineEntry, ThreatLevel};
use crate::scanner::compute_sha256;

pub struct QuarantineVault {
    vault_dir: PathBuf,
    index_path: PathBuf,
    key: [u8; 32],
}

impl QuarantineVault {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        let vault_dir = data_dir.join("quarantine");
        fs::create_dir_all(&vault_dir).map_err(|e| format!("Karantina klasörü oluşturulamadı: {}", e))?;

        let key_path = data_dir.join("vault.key");
        let key = if key_path.exists() {
            let bytes = fs::read(&key_path).map_err(|e| format!("Anahtar okunamadı: {}", e))?;
            if bytes.len() != 32 {
                return Err("Karantina anahtarı bozuk (32 bayt olmalı)".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else {
            let mut arr = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut arr);
            fs::write(&key_path, arr).map_err(|e| format!("Anahtar yazılamadı: {}", e))?;
            arr
        };

        let index_path = vault_dir.join("index.json");
        Ok(Self {
            vault_dir,
            index_path,
            key,
        })
    }

    pub fn list(&self) -> Vec<QuarantineEntry> {
        if !self.index_path.exists() {
            return Vec::new();
        }
        fs::read_to_string(&self.index_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<QuarantineEntry>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_index(&self, entries: &[QuarantineEntry]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        fs::write(&self.index_path, json).map_err(|e| e.to_string())
    }

    /// Encrypts a file with AES-256-GCM into the quarantine vault and deletes the original file.
    pub fn quarantine_file(
        &self,
        path: &Path,
        reason: String,
        threat_level: ThreatLevel,
    ) -> Result<QuarantineEntry, String> {
        if !path.exists() || !path.is_file() {
            return Err(format!("Karantinaya alınacak dosya bulunamadı: {}", path.display()));
        }

        let plaintext = fs::read(path).map_err(|e| format!("Dosya okunamadı: {}", e))?;
        let sha256 = compute_sha256(&plaintext);
        let file_size = plaintext.len() as u64;
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| e.to_string())?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| format!("Şifreleme hatası: {}", e))?;

        // Format: [12-byte nonce][ciphertext]
        let mut blob = Vec::with_capacity(12 + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let id = Uuid::new_v4().to_string();
        let vault_file_name = format!("{}.aqvault", id);
        let vault_file_path = self.vault_dir.join(&vault_file_name);

        fs::write(&vault_file_path, blob)
            .map_err(|e| format!("Karantina dosyası yazılamadı: {}", e))?;

        // Remove original file after encrypted copy is safely written
        fs::remove_file(path)
            .map_err(|e| format!("Orijinal dosya silinemedi (kilitli olabilir): {}", e))?;

        let entry = QuarantineEntry {
            id,
            original_path: path.to_string_lossy().to_string(),
            file_name,
            sha256,
            file_size,
            reason,
            threat_level,
            quarantined_at: Utc::now(),
            vault_file: vault_file_name,
        };

        let mut entries = self.list();
        entries.push(entry.clone());
        self.save_index(&entries)?;

        Ok(entry)
    }

    /// Decrypts and restores a quarantined file back to its original path.
    pub fn restore(&self, id: &str) -> Result<String, String> {
        let mut entries = self.list();
        let pos = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("Karantina kaydı bulunamadı: {}", id))?;

        let entry = entries[pos].clone();
        let vault_file_path = self.vault_dir.join(&entry.vault_file);
        let blob = fs::read(&vault_file_path)
            .map_err(|e| format!("Şifreli karantina dosyası okunamadı: {}", e))?;

        if blob.len() < 12 {
            return Err("Karantina dosyası bozuk.".to_string());
        }

        let (nonce_bytes, ciphertext) = blob.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| e.to_string())?;
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| format!("Şifre çözme hatası: {}", e))?;

        let dest = PathBuf::from(&entry.original_path);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }

        fs::write(&dest, plaintext)
            .map_err(|e| format!("Dosya geri yüklenemedi: {}", e))?;

        let _ = fs::remove_file(&vault_file_path);
        entries.remove(pos);
        self.save_index(&entries)?;

        Ok(entry.original_path)
    }

    /// Permanently deletes a quarantined file from the vault.
    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut entries = self.list();
        let pos = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| format!("Karantina kaydı bulunamadı: {}", id))?;

        let entry = entries.remove(pos);
        let vault_file_path = self.vault_dir.join(&entry.vault_file);
        let _ = fs::remove_file(vault_file_path);
        self.save_index(&entries)?;
        Ok(())
    }

    /// Returns the total size in bytes of all quarantined files currently stored in the vault.
    pub fn total_vault_size_bytes(&self) -> u64 {
        self.list()
            .iter()
            .map(|entry| {
                let vault_file_path = self.vault_dir.join(&entry.vault_file);
                fs::metadata(&vault_file_path)
                    .map(|m| m.len())
                    .unwrap_or(entry.file_size)
            })
            .sum()
    }

    /// Permanently deletes all quarantined files and clears the vault index.
    /// Returns the number of deleted entries.
    pub fn delete_all(&self) -> Result<usize, String> {
        let entries = self.list();
        let count = entries.len();
        for entry in &entries {
            let vault_file_path = self.vault_dir.join(&entry.vault_file);
            let _ = fs::remove_file(vault_file_path);
        }
        self.save_index(&[])?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("aegisav_test_{}_{}", prefix, Uuid::new_v4()));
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
    fn quarantine_encrypt_restore_and_delete_all() {
        let tmp = TempTestDir::new("quarantine");
        let data_dir = tmp.path().join("data");
        let vault = QuarantineVault::new(&data_dir).unwrap();

        let original_bytes: Vec<u8> = b"AegisAV-AES256-GCM-Test-Payload-\x00\x01\xfe\xff".to_vec();
        let sample_path = tmp.path().join("suspect.bin");
        fs::write(&sample_path, &original_bytes).unwrap();

        // Quarantine encrypts and deletes original
        let entry = vault
            .quarantine_file(&sample_path, "Unit test threat".to_string(), ThreatLevel::Malicious)
            .unwrap();
        assert!(!sample_path.exists());
        assert!(vault.total_vault_size_bytes() > 0);
        assert_eq!(vault.list().len(), 1);

        // Restore recovers exact original bytes
        let restored_path = vault.restore(&entry.id).unwrap();
        assert_eq!(PathBuf::from(&restored_path), sample_path);
        assert!(sample_path.exists());
        assert_eq!(fs::read(&sample_path).unwrap(), original_bytes);
        assert!(vault.list().is_empty());
        assert_eq!(vault.total_vault_size_bytes(), 0);

        // Quarantine multiple files and verify delete_all empties vault
        let sample2 = tmp.path().join("suspect2.bin");
        fs::write(&sample2, b"second payload").unwrap();
        vault
            .quarantine_file(&sample_path, "Threat 1".to_string(), ThreatLevel::Malicious)
            .unwrap();
        vault
            .quarantine_file(&sample2, "Threat 2".to_string(), ThreatLevel::Suspicious)
            .unwrap();
        assert_eq!(vault.list().len(), 2);
        assert!(vault.total_vault_size_bytes() > 0);

        let deleted = vault.delete_all().unwrap();
        assert_eq!(deleted, 2);
        assert!(vault.list().is_empty());
        assert_eq!(vault.total_vault_size_bytes(), 0);
    }
}
