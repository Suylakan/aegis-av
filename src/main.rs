#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod browser_audit;
mod canary;
mod firewall;
mod gui;
mod history;
mod memory_scan;
mod models;
mod notify_win;
mod process_audit;
mod quarantine;
mod sandbox;
mod scan_cache;
mod scanner;
mod settings;
mod system_audit;
mod tools;
mod watcher;
mod yara_engine;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand};

use crate::canary::CanaryShield;
use crate::firewall::FirewallManager;
use crate::gui::{run_gui, GuiAppState};
use crate::models::ThreatLevel;
use crate::quarantine::QuarantineVault;
use crate::sandbox::run_in_sandbox;
use crate::scanner::{FullScanManager, Scanner};
use crate::settings::AppSettings;
use crate::watcher::RealtimeWatcher;

#[cfg(windows)]
fn attach_parent_console_if_cli() {
    if std::env::args().len() > 1 {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(dwProcessId: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(windows)]
struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_guard() -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let mutex_name: Vec<u16> = "Local\\AegisAV_SingleInstance_Mutex_v1"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard { handle });
    }
    let last_err = unsafe { GetLastError() };
    if last_err == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(SingleInstanceGuard { handle })
}

#[derive(Parser)]
#[command(
    name = "AegisAV",
    version,
    about = "AegisAV — Windows Home uyumlu yerel Rust antivirüs, tam tarama, güvenlik duvarı, izole sandbox ve şifreli karantina"
)]
struct Cli {
    /// Belirtilen dosya veya klasörü taramak üzere doğrudan grafik arayüzü başlatır
    #[arg(long)]
    scan_gui: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Bir dosya veya klasörü statik/sezgisel tarar
    Scan {
        path: PathBuf,
        #[arg(short, long)]
        quarantine: bool,
    },
    /// Şüpheli dosyayı Windows Home uyumlu izole sandbox içinde çalıştırıp analiz eder
    Sandbox {
        path: PathBuf,
        #[arg(short, long, default_value_t = 6)]
        timeout: u64,
    },
    /// YARA Forge Core kurallarını indirir/derler ve isteğe bağlı olarak MalwareBazaar imzalarını günceller
    UpdateDb {
        /// Abuse.ch MalwareBazaar Auth-Key (isteğe bağlı, https://bazaar.abuse.ch/)
        #[arg(long)]
        mb_key: Option<String>,
    },
    /// Karantina kasasını yönetir
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// İmza veritabanına yeni bir SHA-256 zararlı hash'i ekler
    AddSig { sha256: String, name: String },
    /// Yüklü YARA Forge Core kural sayısını ve imza veritabanı durumunu gösterir
    Status,
    /// Sistem güvenlik sağlığı denetimi (0-100 skor, hosts, UAC, firewall, USB sürücüler) çalıştırır
    Audit,
    /// Bir dosyanın SHA-256/SHA-512 hash, entropi, Authenticode imza ve PE bölüm bilgilerini inceler
    Inspect { path: PathBuf },
    /// Çalışan süreçlerin RAM (bellek içi) yürütülebilir bölgelerini YARA-X ile tarar (dosyasız zararlı tespiti)
    Memscan,
}

#[derive(Subcommand)]
enum QuarantineAction {
    List,
    Restore { id: String },
    Delete { id: String },
}

fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AegisAV")
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_cli();

    let cli = Cli::parse();

    // Enforce single-instance only for GUI mode (CLI subcommands run freely)
    #[cfg(windows)]
    let _single_instance_guard = if cli.command.is_none() {
        match acquire_single_instance_guard() {
            Some(guard) => Some(guard),
            None => {
                crate::gui::bring_aegis_window_to_front();
                std::process::exit(0);
            }
        }
    } else {
        None
    };

    let data_dir = default_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);

    let scanner = Scanner::new(&data_dir);
    let vault = match QuarantineVault::new(&data_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Karantina kasası başlatılamadı: {}", e);
            std::process::exit(1);
        }
    };

    match cli.command {
        None => {
            let app_settings = AppSettings::load(&data_dir);
            let auto_q_init = app_settings.auto_quarantine;
            let scanner_arc = Arc::new(Mutex::new(scanner));
            let vault_arc = Arc::new(Mutex::new(vault));
            let events_arc = Arc::new(Mutex::new(Vec::new()));
            let auto_q_arc = Arc::new(Mutex::new(auto_q_init));
            let total_scans_arc = Arc::new(Mutex::new(0));
            let threats_arc = Arc::new(Mutex::new(0));
            let settings_arc = Arc::new(Mutex::new(app_settings));

            // Automatically start Real-Time Protection on Downloads + Desktop at launch
            let mut rt_watcher = RealtimeWatcher::new();
            let mut default_dirs = Vec::new();
            if let Some(dl) = dirs::download_dir() {
                default_dirs.push(dl);
            }
            if let Some(desk) = dirs::desktop_dir() {
                default_dirs.push(desk);
            }
            let _ = rt_watcher.start(
                default_dirs,
                scanner_arc.clone(),
                vault_arc.clone(),
                events_arc.clone(),
                auto_q_arc.clone(),
                total_scans_arc.clone(),
                threats_arc.clone(),
                settings_arc.clone(),
            );

            let state = GuiAppState {
                data_dir: data_dir.clone(),
                scanner: scanner_arc,
                full_scan: Arc::new(FullScanManager::new()),
                firewall: Arc::new(FirewallManager::new(&data_dir)),
                vault: vault_arc,
                watcher: Arc::new(Mutex::new(rt_watcher)),
                canary: Arc::new(Mutex::new(CanaryShield::new())),
                events: events_arc,
                auto_quarantine: auto_q_arc,
                total_scans: total_scans_arc,
                threats_detected: threats_arc,
                settings: settings_arc,
            };

            if let Err(e) = run_gui(state, cli.scan_gui) {
                eprintln!("Hata: {}", e);
                std::process::exit(1);
            }
        }
        Some(Commands::Scan { path, quarantine }) => match scanner.scan_path(&path) {
            Ok(reports) => {
                for r in reports {
                    let badge = match r.verdict {
                        ThreatLevel::Clean => "TEMIZ",
                        ThreatLevel::Suspicious => "SUPHELI",
                        ThreatLevel::Malicious => "ZARARLI",
                    };
                    println!(
                        "[{}] (Skor: {}/100 | Entropi: {:.2}) {}",
                        badge, r.score, r.entropy, r.file_path
                    );
                    for f in &r.findings {
                        println!("   -> [{}] {} (+{})", f.rule_name, f.description, f.score);
                    }
                    if quarantine && r.verdict == ThreatLevel::Malicious {
                        let reason = r
                            .findings
                            .first()
                            .map(|f| f.description.clone())
                            .unwrap_or_else(|| "Zararlı tespit".to_string());
                        match vault.quarantine_file(&PathBuf::from(&r.file_path), reason, r.verdict)
                        {
                            Ok(entry) => {
                                println!("   [KARANTINA] Şifrelenerek kasaya alındı (ID: {})", entry.id)
                            }
                            Err(e) => eprintln!("   [KARANTINA HATASI] {}", e),
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Tarama hatası: {}", e);
                std::process::exit(1);
            }
        },
        Some(Commands::Sandbox { path, timeout }) => match run_in_sandbox(&data_dir, &path, timeout) {
            Ok(r) => {
                println!("=== AegisAV Sandbox Raporu (#{}) ===", r.run_id);
                println!("İzolasyon Modu : {}", r.isolation_mode);
                println!("Karar          : {:?} (Skor: {}/100)", r.verdict, r.score);
                println!("Süre           : {} ms (Timeout: {})", r.duration_ms, r.timed_out);
                println!("Süreçler       : {:?}", r.spawned_processes);
                println!("Yeni Dosyalar  : {:?}", r.created_files);
                println!("Ağ Denemeleri  : {:?}", r.network_attempts);
                for f in r.findings {
                    println!("  -> [{}] {} (+{})", f.rule_name, f.description, f.score);
                }
            }
            Err(e) => {
                eprintln!("Sandbox hatası: {}", e);
                std::process::exit(1);
            }
        },
        Some(Commands::UpdateDb { mb_key }) => {
            println!("YARA Forge Core kuralları indiriliyor ve YARA-X ile derleniyor...");
            match crate::yara_engine::YaraEngine::download_and_compile_yara_forge(&data_dir) {
                Ok((_rules, count)) => {
                    println!(
                        "Tamamlandı! {} adet YARA Forge Core kuralı derlendi ve şifreli veritabanına kaydedildi.",
                        count
                    );
                }
                Err(e) => {
                    eprintln!("YARA Forge Core güncelleme hatası: {}", e);
                    std::process::exit(1);
                }
            }

            if let Some(key) = mb_key {
                let mut sc = scanner;
                println!("Abuse.ch MalwareBazaar üzerinden güncel zararlı imzaları indiriliyor...");
                match sc.update_from_malwarebazaar(&key) {
                    Ok((added, total)) => {
                        println!(
                            "Tamamlandı! {} yeni imza eklendi (Toplam: {} imza).",
                            added, total
                        );
                    }
                    Err(e) => {
                        eprintln!("MalwareBazaar güncelleme hatası: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        Some(Commands::Quarantine { action }) => match action {
            QuarantineAction::List => {
                let items = vault.list();
                if items.is_empty() {
                    println!("Karantina kasası boş.");
                } else {
                    for e in items {
                        println!(
                            "ID: {} | Dosya: {} | Seviye: {:?} | Orijinal: {}",
                            e.id, e.file_name, e.threat_level, e.original_path
                        );
                    }
                }
            }
            QuarantineAction::Restore { id } => match vault.restore(&id) {
                Ok(path) => println!("Dosya geri yüklendi: {}", path),
                Err(e) => eprintln!("Geri yükleme hatası: {}", e),
            },
            QuarantineAction::Delete { id } => match vault.delete(&id) {
                Ok(()) => println!("Karantina dosyası kalıcı olarak silindi."),
                Err(e) => eprintln!("Silme hatası: {}", e),
            },
        },
        Some(Commands::AddSig { sha256, name }) => {
            let mut sc = scanner;
            match sc.add_signature(sha256, name) {
                Ok(()) => println!("İmza veritabanına eklendi."),
                Err(e) => eprintln!("Hata: {}", e),
            }
        }
        Some(Commands::Status) => {
            println!("Veri Dizini      : {}", data_dir.display());
            println!("YARA Forge Core  : {} kural", scanner.yara_rules_count());
            println!("İmza Veritabanı  : {} SHA-256 hash", scanner.signature_count());
        }
        Some(Commands::Audit) => {
            let report =
                system_audit::run_system_audit(scanner.yara_rules_count(), false, false);
            let grade = if report.score >= 80 {
                "IYI"
            } else if report.score >= 50 {
                "ORTA"
            } else {
                "RISKLI"
            };
            println!("=== AegisAV Sistem Güvenlik Sağlığı Denetimi ===");
            println!(
                "Güvenlik Skoru   : {}/100 ({})",
                report.score, grade
            );
            println!(
                "Denetim Zamanı   : {}",
                report.audited_at.format("%Y-%m-%d %H:%M:%S UTC")
            );
            println!("------------------------------------------------");
            for c in &report.checks {
                let status = if c.passed { "OK" } else { "UYARI" };
                println!(
                    "[{}] {} ({}/{} puan)",
                    status, c.name, c.points, c.max_points
                );
                println!("     {}", c.details);
            }
            if !report.suspicious_hosts.is_empty() {
                println!("------------------------------------------------");
                println!("Şüpheli Hosts Kayıtları ({}):", report.suspicious_hosts.len());
                for h in &report.suspicious_hosts {
                    println!("  ! {}", h);
                }
            }
            println!("------------------------------------------------");
            if report.removable_drives.is_empty() {
                println!("Takılı USB / Çıkarılabilir Disk: Yok");
            } else {
                println!(
                    "Takılı USB / Çıkarılabilir Disk ({}): {}",
                    report.removable_drives.len(),
                    report.removable_drives.join(", ")
                );
            }
        }
        Some(Commands::Inspect { path }) => match tools::inspect_file(&path) {
            Ok(rep) => {
                println!("=== AegisAV Dosya Müfettişi ===");
                println!("Dosya Adı        : {}", rep.file_name);
                println!("Dosya Yolu       : {}", rep.file_path);
                println!("Boyut            : {}", tools::format_bytes(rep.file_size));
                println!("SHA-256          : {}", rep.sha256);
                println!("SHA-512          : {}", rep.sha512);
                println!("Entropi          : {:.3} / 8.000", rep.entropy);
                println!(
                    "Authenticode İmza: {}",
                    if rep.digitally_signed {
                        "Geçerli (İmzalı)"
                    } else {
                        "İmzasız / Doğrulanamadı"
                    }
                );
                if rep.is_pe {
                    println!(
                        "PE Yapısı        : {} | {} bölüm | {} içe aktarım (import)",
                        if rep.is_64bit { "PE64 (64-bit)" } else { "PE32 (32-bit)" },
                        rep.sections.len(),
                        rep.import_count
                    );
                    if !rep.sections.is_empty() {
                        println!("------------------------------------------------");
                        println!(
                            "{:<12} {:>12} {:>10} {:>14}",
                            "Bölüm", "Ham Boyut", "Entropi", "Çalıştırılabilir"
                        );
                        for s in &rep.sections {
                            println!(
                                "{:<12} {:>12} {:>10.3} {:>14}",
                                s.name,
                                s.size,
                                s.entropy,
                                if s.executable { "Evet" } else { "Hayır" }
                            );
                        }
                    }
                } else {
                    println!("PE Yapısı        : PE yürütülebilir dosyası değil");
                }
            }
            Err(e) => {
                eprintln!("Dosya inceleme hatası: {}", e);
                std::process::exit(1);
            }
        },
        Some(Commands::Memscan) => {
            println!("=== AegisAV RAM (Bellek İçi) Süreç Taraması ===");
            let report = memory_scan::scan_running_processes_memory(scanner.yara_rules());
            let scanned_mb = report.bytes_scanned as f64 / (1024.0 * 1024.0);
            println!(
                "Taranan Süreç    : {} (Atlanan/Korumalı: {})",
                report.processes_scanned, report.processes_skipped
            );
            println!("Taranan Bölge    : {}", report.regions_scanned);
            println!("Taranan Bellek MB: {:.2} MB", scanned_mb);
            println!("Süre             : {} ms", report.duration_ms);
            println!("------------------------------------------------");
            if report.hits.is_empty() {
                println!("Sonuç            : TEMİZ (Bellek içi zararlı tespit edilmedi)");
            } else {
                println!(
                    "Sonuç            : {} ADET ŞÜPHELİ/ZARARLI BELLEK EŞLEŞMESİ!",
                    report.hits.len()
                );
                for hit in &report.hits {
                    println!(
                        "  ! PID {} | {} | Adres: {} ({} bayt)",
                        hit.pid, hit.process_name, hit.region_address, hit.region_size
                    );
                    if !hit.process_path.is_empty() {
                        println!("    Yol    : {}", hit.process_path);
                    }
                    println!("    Kurallar: {}", hit.matched_rules.join(", "));
                }
            }
        }
    }
}
