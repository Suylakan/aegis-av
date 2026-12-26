use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, Timelike, Utc};
use eframe::egui;

#[cfg(windows)]
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
#[cfg(windows)]
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::browser_audit::{audit_browser_extensions, BrowserExtension};
use crate::canary::CanaryShield;
use crate::firewall::{flush_dns_cache, is_elevated_admin, FirewallManager};
use crate::history::{format_duration, mode_label, HistoryStore, ScanHistoryEntry};
use crate::memory_scan::{scan_running_processes_memory, MemoryScanReport};
use crate::models::{
    DnsCacheEntry, FirewallOverview, FirewallRule, FullScanStatus, SandboxReport, ScanReport,
    ThreatLevel, WatcherEvent,
};
use crate::notify_win;
use crate::process_audit::{
    disable_scheduled_task, disable_startup_item, list_running_processes, list_scheduled_tasks,
    list_startup_items, terminate_process, ProcessEntry, ScheduledTaskEntry, StartupEntry,
};
use crate::quarantine::QuarantineVault;
use crate::sandbox::run_in_sandbox;
use crate::scan_cache::ScanCache;
use crate::scanner::{FullScanManager, Scanner};
use crate::settings::{set_windows_autostart, sync_context_menu, AppSettings};
use crate::system_audit::{run_system_audit, start_usb_monitor, SystemAuditReport};
use crate::tools::{
    format_bytes, inspect_file, lookup_virustotal_hash, shred_file, FileInspectionReport,
    VirusTotalReport,
};
use crate::watcher::RealtimeWatcher;
use crate::yara_engine::YaraEngine;

const LOGO_PNG: &[u8] = include_bytes!("../assets/aegis_logo.png");
pub const WINDOW_TITLE: &str = "AegisAV — Yerel Rust Antivirüs & Sandbox";

#[cfg(windows)]
pub fn bring_aegis_window_to_front() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let title_wide: Vec<u16> = WINDOW_TITLE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title_wide.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
            true
        } else {
            false
        }
    }
}

// Color palette — sleek dark security dashboard
const BG_APP: egui::Color32 = egui::Color32::from_rgb(13, 17, 23);
const BG_SIDEBAR: egui::Color32 = egui::Color32::from_rgb(17, 24, 34);
const BG_CARD: egui::Color32 = egui::Color32::from_rgb(22, 29, 41);
const BG_CARD_ALT: egui::Color32 = egui::Color32::from_rgb(28, 37, 52);
const BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(42, 54, 74);

const TEXT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(241, 245, 249);
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);

const ACCENT_CYAN: egui::Color32 = egui::Color32::from_rgb(34, 211, 238);
const ACCENT_BLUE: egui::Color32 = egui::Color32::from_rgb(59, 130, 246);
const ACCENT_GREEN: egui::Color32 = egui::Color32::from_rgb(16, 185, 129);
const ACCENT_AMBER: egui::Color32 = egui::Color32::from_rgb(245, 158, 11);
const ACCENT_RED: egui::Color32 = egui::Color32::from_rgb(239, 68, 68);

pub struct GuiAppState {
    pub data_dir: PathBuf,
    pub scanner: Arc<Mutex<Scanner>>,
    pub full_scan: Arc<FullScanManager>,
    pub firewall: Arc<FirewallManager>,
    pub vault: Arc<Mutex<QuarantineVault>>,
    pub watcher: Arc<Mutex<RealtimeWatcher>>,
    pub canary: Arc<Mutex<CanaryShield>>,
    pub events: Arc<Mutex<Vec<WatcherEvent>>>,
    pub auto_quarantine: Arc<Mutex<bool>>,
    pub total_scans: Arc<Mutex<u64>>,
    pub threats_detected: Arc<Mutex<u64>>,
    pub settings: Arc<Mutex<AppSettings>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Scan,
    ProcessStartup,
    BrowserAudit,
    Firewall,
    Sandbox,
    Quarantine,
    Realtime,
    ReportsWhitelist,
    Tools,
    Settings,
}

enum TrayAction {
    Show,
    QuickScan,
    Quit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToastKind {
    Info,
    Success,
    Error,
}

struct Toast {
    message: String,
    kind: ToastKind,
    created_at: Instant,
}

enum BgMessage {
    CustomScanDone(Result<Vec<ScanReport>, String>),
    DemoScanDone(Result<ScanReport, String>),
    SandboxDone(Result<SandboxReport, String>),
    SigUpdateDone(Result<(usize, usize), String>),
    YaraUpdateDone(Result<usize, String>),
    FirewallRefreshed(FirewallOverview),
    FirewallRuleAdded(Result<FirewallRule, String>),
    FirewallRuleRemoved(Result<String, String>),
    FirewallRulesExported(Result<(usize, String), String>),
    FirewallRulesImported(Result<(usize, usize), String>),
    FirewallSuspiciousBlocked(Result<usize, String>),
    C2BlocklistUpdated(Result<(usize, usize), String>),
    DnsCacheInspected(Vec<DnsCacheEntry>),
    DnsCacheFlushed(Result<(), String>),
    ProcessAuditRefreshed(Vec<ProcessEntry>, Vec<StartupEntry>, Vec<ScheduledTaskEntry>),
    BrowserAuditRefreshed(Vec<BrowserExtension>),
    SystemAuditRefreshed(SystemAuditReport),
    FileInspected(Result<FileInspectionReport, String>),
    FileShredded(Result<(String, u64, u8), String>),
    MemoryScanDone(MemoryScanReport),
    CustomYaraTestDone(Result<(usize, Vec<String>, String), String>),
    VirusTotalLookupDone(String, Result<VirusTotalReport, String>),
}

const DEFAULT_CUSTOM_YARA_TEMPLATE: &str = r#"rule Aegis_Ornek_Kural
{
    meta:
        description = "AegisAV özel YARA kural şablonu"
        author = "AegisAV"
    strings:
        $a = "AEGIS_TEST_MARKER" ascii nocase
    condition:
        $a
}
"#;

fn load_logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(LOGO_PNG).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    Some((rgba.into_raw(), w, h))
}

#[cfg(windows)]
fn load_tray_icon() -> Option<Icon> {
    let img = image::load_from_memory(LOGO_PNG).ok()?;
    let resized = img.resize_exact(32, 32, image::imageops::FilterType::Lanczos3);
    let rgba = resized.to_rgba8();
    let (w, h) = rgba.dimensions();
    Icon::from_rgba(rgba.into_raw(), w, h).ok()
}

const DEMO_PAYLOAD_XOR: &[u8] = &[
    0x08, 0x1F, 0x17, 0x7A, 0x1B, 0x3F, 0x3D, 0x33, 0x29, 0x1B, 0x0C, 0x7A, 0x1D, 0x2F, 0x2C, 0x3F,
    0x34, 0x36, 0x33, 0x7A, 0x0E, 0x3F, 0x29, 0x2E, 0x7A, 0x1E, 0x35, 0x29, 0x23, 0x3B, 0x29, 0x33,
    0x57, 0x50, 0x08, 0x1F, 0x17, 0x7A, 0x2A, 0x35, 0x2D, 0x3F, 0x28, 0x29, 0x32, 0x3F, 0x36, 0x36,
    0x7A, 0x77, 0x0D, 0x33, 0x34, 0x3E, 0x35, 0x2D, 0x09, 0x2E, 0x23, 0x36, 0x3F, 0x7A, 0x12, 0x33,
    0x3E, 0x3E, 0x3F, 0x34, 0x7A, 0x77, 0x1F, 0x34, 0x39, 0x35, 0x3E, 0x3F, 0x3E, 0x19, 0x35, 0x37,
    0x37, 0x3B, 0x34, 0x3E, 0x7A, 0x3E, 0x1D, 0x0C, 0x20, 0x3E, 0x1B, 0x67, 0x67, 0x57, 0x50, 0x08,
    0x1F, 0x17, 0x7A, 0x2C, 0x29, 0x29, 0x3B, 0x3E, 0x37, 0x33, 0x34, 0x7A, 0x3E, 0x3F, 0x36, 0x3F,
    0x2E, 0x3F, 0x7A, 0x29, 0x32, 0x3B, 0x3E, 0x35, 0x2D, 0x29, 0x7A, 0x75, 0x3B, 0x36, 0x36, 0x57,
    0x50,
];

#[inline(never)]
fn decode_demo_payload() -> Vec<u8> {
    let key = std::hint::black_box(0x5Au8);
    let encoded = std::hint::black_box(DEMO_PAYLOAD_XOR);
    encoded.iter().map(|&b| b ^ key).collect()
}

pub fn run_gui(state: GuiAppState, initial_scan_path: Option<PathBuf>) -> Result<(), String> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([960.0, 620.0])
        .with_title(WINDOW_TITLE);

    if let Some((rgba, width, height)) = load_logo_rgba() {
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba,
            width,
            height,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(AegisApp::new(cc, state, initial_scan_path)))),
    )
    .map_err(|e| format!("GUI başlatılamadı: {}", e))
}

struct AegisApp {
    state: GuiAppState,
    active_tab: Tab,
    logo_texture: Option<egui::TextureHandle>,
    is_admin: bool,

    tx: Sender<BgMessage>,
    rx: Receiver<BgMessage>,

    // Toast notification
    toast: Option<Toast>,

    // Overview / Lab
    sig_updating: bool,
    yara_updating: bool,
    mb_auth_key: String,
    vt_api_key: String,
    vt_cache: HashMap<String, VirusTotalReport>,
    vt_pending: HashSet<String>,
    demo_scan_busy: bool,
    demo_scan_result: Option<ScanReport>,
    system_audit: Option<SystemAuditReport>,
    system_audit_busy: bool,

    // Custom Scan & RAM Memory Scan
    custom_scan_path: String,
    pending_initial_scan: Option<String>,
    custom_scan_busy: bool,
    custom_scan_results: Vec<ScanReport>,
    mem_scan_busy: bool,
    mem_scan_report: Option<MemoryScanReport>,
    quarantined_paths: Vec<String>,
    whitelisted_hashes: HashSet<String>,

    // Firewall
    fw_overview: FirewallOverview,
    fw_busy: bool,
    c2_updating: bool,
    fw_target_type: String,
    fw_target_input: String,
    fw_direction: String,
    fw_conn_filter: String,
    dns_cache_entries: Vec<DnsCacheEntry>,
    dns_cache_busy: bool,
    dns_cache_scanned_once: bool,

    // Sandbox
    sandbox_path: String,
    sandbox_timeout: u64,
    sandbox_busy: bool,
    sandbox_report: Option<SandboxReport>,

    // Quarantine cache
    quarantine_items: Vec<crate::models::QuarantineEntry>,
    quarantine_vault_size_bytes: u64,
    quarantine_filter: String,
    quarantine_confirm_clear_all: bool,

    // Reports & Whitelist
    scan_history: Vec<ScanHistoryEntry>,
    whitelist_entries: Vec<(String, String)>,
    full_scan_was_running: bool,

    // Realtime
    realtime_dir_input: String,

    // Process & Startup Auditor
    proc_list: Vec<ProcessEntry>,
    startup_list: Vec<StartupEntry>,
    scheduled_tasks: Vec<ScheduledTaskEntry>,
    proc_busy: bool,
    proc_loaded_once: bool,
    proc_filter: String,
    proc_unsigned_only: bool,
    proc_confirm_kill: Option<(u32, String)>,

    // Browser Extension Security Auditor
    browser_extensions: Vec<BrowserExtension>,
    browser_audit_busy: bool,
    browser_audit_loaded_once: bool,
    browser_filter: String,
    browser_risk_only: bool,

    // Tools: File Inspector & Secure Shredder
    inspect_path: String,
    inspect_busy: bool,
    inspect_report: Option<FileInspectionReport>,
    inspect_expected_sha256: String,
    shred_path: String,
    shred_passes: u8,
    shred_confirm_armed: bool,
    shred_busy: bool,
    shred_last_result: Option<String>,

    // Tools: Custom YARA Rule Editor & Test Lab
    yara_custom_source: String,
    yara_test_file_path: String,
    yara_test_busy: bool,
    yara_test_result: Option<Result<(usize, Vec<String>, String), String>>,
    yara_editor_status: Option<(bool, String)>,

    // System Tray & Close Handling
    #[cfg(windows)]
    _tray_icon: Option<TrayIcon>,
    #[cfg(windows)]
    last_tray_tooltip: String,
    #[cfg(windows)]
    last_tray_tooltip_update: Instant,
    tray_rx: Receiver<TrayAction>,
    force_quit: Arc<AtomicBool>,
}

impl AegisApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        state: GuiAppState,
        initial_scan_path: Option<PathBuf>,
    ) -> Self {
        setup_theme(&cc.egui_ctx);
        setup_fonts(&cc.egui_ctx);

        let logo_texture = load_logo_rgba().map(|(rgba, w, h)| {
            let color_image =
                egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
            cc.egui_ctx
                .load_texture("aegis_logo", color_image, egui::TextureOptions::LINEAR)
        });

        let (tx, rx) = mpsc::channel();
        let is_admin = is_elevated_admin();
        let initial_rules = state.firewall.list_rules();
        let initial_c2_count = state.firewall.c2_ip_count();
        let (quarantine_items, quarantine_vault_size_bytes) = state
            .vault
            .lock()
            .map(|v| (v.list(), v.total_vault_size_bytes()))
            .unwrap_or_default();
        let (whitelisted_hashes, whitelist_entries) = state
            .scanner
            .lock()
            .map(|s| (s.whitelist_hashes(), s.list_whitelist()))
            .unwrap_or_default();
        let scan_history = HistoryStore::load(&state.data_dir);
        let mb_auth_key = fs::read_to_string(state.data_dir.join("mb_key.txt"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let vt_api_key = fs::read_to_string(state.data_dir.join("vt_key.txt"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let yara_custom_source = YaraEngine::load_custom_source_encrypted(&state.data_dir)
            .unwrap_or_else(|| DEFAULT_CUSTOM_YARA_TEMPLATE.to_string());

        let (tray_tx, tray_rx) = mpsc::channel::<TrayAction>();
        let force_quit = Arc::new(AtomicBool::new(false));

        #[cfg(windows)]
        let tray_icon = {
            let tray_menu = Menu::new();
            let open_item = MenuItem::new("AegisAV'yi Aç", true, None);
            let scan_item = MenuItem::new("Hızlı Tarama Başlat", true, None);
            let quit_item = MenuItem::new("Çıkış", true, None);
            let _ = tray_menu.append(&open_item);
            let _ = tray_menu.append(&scan_item);
            let _ = tray_menu.append(&PredefinedMenuItem::separator());
            let _ = tray_menu.append(&quit_item);

            let open_id = open_item.id().clone();
            let scan_id = scan_item.id().clone();
            let quit_id = quit_item.id().clone();

            let tx_thread = tray_tx.clone();
            let ctx_thread = cc.egui_ctx.clone();
            let fq_thread = force_quit.clone();
            std::thread::spawn(move || {
                let menu_rx = MenuEvent::receiver();
                let tray_event_rx = TrayIconEvent::receiver();
                loop {
                    while let Ok(event) = menu_rx.try_recv() {
                        if event.id == open_id {
                            bring_aegis_window_to_front();
                            let _ = tx_thread.send(TrayAction::Show);
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Focus);
                            ctx_thread.request_repaint();
                        } else if event.id == scan_id {
                            bring_aegis_window_to_front();
                            let _ = tx_thread.send(TrayAction::QuickScan);
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Focus);
                            ctx_thread.request_repaint();
                        } else if event.id == quit_id {
                            fq_thread.store(true, Ordering::SeqCst);
                            bring_aegis_window_to_front();
                            let _ = tx_thread.send(TrayAction::Quit);
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Close);
                            ctx_thread.request_repaint();
                            return;
                        }
                    }

                    while let Ok(event) = tray_event_rx.try_recv() {
                        let should_show = matches!(
                            event,
                            TrayIconEvent::DoubleClick {
                                button: MouseButton::Left,
                                ..
                            } | TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            }
                        );
                        if should_show {
                            bring_aegis_window_to_front();
                            let _ = tx_thread.send(TrayAction::Show);
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                            ctx_thread.send_viewport_cmd(egui::ViewportCommand::Focus);
                            ctx_thread.request_repaint();
                        }
                    }

                    if fq_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });

            let mut builder = TrayIconBuilder::new()
                .with_menu(Box::new(tray_menu))
                .with_tooltip("AegisAV — Gerçek Zamanlı Koruma Aktif");
            if let Some(icon) = load_tray_icon() {
                builder = builder.with_icon(icon);
            }
            builder.build().ok()
        };

        // Background scheduler for daily Quick Scan (runs even when minimized to tray)
        {
            let sched_settings = state.settings.clone();
            let sched_scanner = state.scanner.clone();
            let sched_full_scan = state.full_scan.clone();
            let sched_data_dir = state.data_dir.clone();
            let sched_total_scans = state.total_scans.clone();
            let sched_threats = state.threats_detected.clone();
            let sched_ctx = cc.egui_ctx.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(30));
                let now = chrono::Local::now();
                let current_hour = now.hour() as u8;
                let today_str = now.format("%Y-%m-%d").to_string();

                let should_trigger = sched_settings
                    .lock()
                    .map(|s| {
                        s.scheduled_scan_enabled
                            && s.scheduled_scan_hour == current_hour
                            && s.last_scheduled_scan.as_deref() != Some(today_str.as_str())
                    })
                    .unwrap_or(false);

                if should_trigger && !sched_full_scan.is_running() {
                    let scan_inputs = sched_scanner
                        .lock()
                        .ok()
                        .map(|sc| (sc.db.clone(), sc.whitelist_hashes(), sc.yara_rules()));
                    let excluded = sched_settings
                        .lock()
                        .map(|s| s.excluded_dirs.clone())
                        .unwrap_or_default();

                    if let Some((db, whitelist, yara_rules)) = scan_inputs {
                        if sched_full_scan
                            .start(
                                "quick".to_string(),
                                db,
                                whitelist,
                                yara_rules,
                                excluded,
                                sched_data_dir.clone(),
                                sched_total_scans.clone(),
                                sched_threats.clone(),
                            )
                            .is_ok()
                        {
                            if let Ok(mut s) = sched_settings.lock() {
                                s.last_scheduled_scan = Some(today_str);
                                let _ = s.save(&sched_data_dir);
                            }
                            sched_ctx.request_repaint();
                        }
                    }
                }
            });
        }

        // Real-Time USB / Removable Drive Plug-In Watcher & Auto-Scanner
        start_usb_monitor(
            state.scanner.clone(),
            state.vault.clone(),
            state.events.clone(),
            state.total_scans.clone(),
            state.threats_detected.clone(),
            state.settings.clone(),
        );

        let (initial_tab, initial_scan_str, pending_initial_scan) = match initial_scan_path {
            Some(p) => {
                let s = p.to_string_lossy().to_string();
                (Tab::Scan, s.clone(), Some(s))
            }
            None => (Tab::Overview, String::new(), None),
        };

        let mut app = Self {
            state,
            active_tab: initial_tab,
            logo_texture,
            is_admin,
            tx,
            rx,
            toast: None,
            sig_updating: false,
            yara_updating: false,
            mb_auth_key,
            vt_api_key,
            vt_cache: HashMap::new(),
            vt_pending: HashSet::new(),
            demo_scan_busy: false,
            demo_scan_result: None,
            system_audit: None,
            system_audit_busy: false,
            custom_scan_path: initial_scan_str,
            pending_initial_scan,
            custom_scan_busy: false,
            custom_scan_results: Vec::new(),
            mem_scan_busy: false,
            mem_scan_report: None,
            quarantined_paths: Vec::new(),
            whitelisted_hashes,
            fw_overview: FirewallOverview {
                is_admin,
                rules: initial_rules,
                connections: Vec::new(),
                c2_ip_count: initial_c2_count,
            },
            fw_busy: false,
            c2_updating: false,
            fw_target_type: "app".to_string(),
            fw_target_input: String::new(),
            fw_direction: "both".to_string(),
            fw_conn_filter: String::new(),
            dns_cache_entries: Vec::new(),
            dns_cache_busy: false,
            dns_cache_scanned_once: false,
            sandbox_path: String::new(),
            sandbox_timeout: 6,
            sandbox_busy: false,
            sandbox_report: None,
            quarantine_items,
            quarantine_vault_size_bytes,
            quarantine_filter: String::new(),
            quarantine_confirm_clear_all: false,
            scan_history,
            whitelist_entries,
            full_scan_was_running: false,
            realtime_dir_input: String::new(),
            proc_list: Vec::new(),
            startup_list: Vec::new(),
            scheduled_tasks: Vec::new(),
            proc_busy: false,
            proc_loaded_once: false,
            proc_filter: String::new(),
            proc_unsigned_only: false,
            proc_confirm_kill: None,
            browser_extensions: Vec::new(),
            browser_audit_busy: false,
            browser_audit_loaded_once: false,
            browser_filter: String::new(),
            browser_risk_only: false,
            inspect_path: String::new(),
            inspect_busy: false,
            inspect_report: None,
            inspect_expected_sha256: String::new(),
            shred_path: String::new(),
            shred_passes: 3,
            shred_confirm_armed: false,
            shred_busy: false,
            shred_last_result: None,
            yara_custom_source,
            yara_test_file_path: String::new(),
            yara_test_busy: false,
            yara_test_result: None,
            yara_editor_status: None,
            #[cfg(windows)]
            _tray_icon: tray_icon,
            #[cfg(windows)]
            last_tray_tooltip: "AegisAV — Gerçek Zamanlı Koruma Aktif".to_string(),
            #[cfg(windows)]
            last_tray_tooltip_update: Instant::now()
                .checked_sub(Duration::from_secs(2))
                .unwrap_or_else(Instant::now),
            tray_rx,
            force_quit,
        };

        // Load initial firewall connections and system health audit asynchronously
        app.refresh_firewall(&cc.egui_ctx);
        app.refresh_system_audit(&cc.egui_ctx);
        app
    }

    fn set_toast(&mut self, msg: impl Into<String>, kind: ToastKind) {
        self.toast = Some(Toast {
            message: msg.into(),
            kind,
            created_at: Instant::now(),
        });
    }

    fn refresh_quarantine(&mut self) {
        if let Ok(v) = self.state.vault.lock() {
            self.quarantine_items = v.list();
            self.quarantine_vault_size_bytes = v.total_vault_size_bytes();
        }
        if self.quarantine_items.is_empty() {
            self.quarantine_confirm_clear_all = false;
        }
    }

    fn refresh_reports_and_whitelist(&mut self) {
        self.scan_history = HistoryStore::load(&self.state.data_dir);
        if let Ok(sc) = self.state.scanner.lock() {
            self.whitelist_entries = sc.list_whitelist();
            self.whitelisted_hashes = sc.whitelist_hashes();
        }
    }

    fn refresh_firewall(&mut self, ctx: &egui::Context) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let overview = fw.overview();
            let _ = tx.send(BgMessage::FirewallRefreshed(overview));
            ctx_clone.request_repaint();
        });
    }

    fn update_c2_blocklist(&mut self, ctx: &egui::Context) {
        if self.c2_updating {
            return;
        }
        self.c2_updating = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = fw.update_c2_blocklist();
            let _ = tx.send(BgMessage::C2BlocklistUpdated(res));
            ctx_clone.request_repaint();
        });
    }

    fn scan_dns_cache(&mut self, ctx: &egui::Context) {
        if self.dns_cache_busy {
            return;
        }
        self.dns_cache_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let entries = fw.inspect_dns_cache();
            let _ = tx.send(BgMessage::DnsCacheInspected(entries));
            ctx_clone.request_repaint();
        });
    }

    fn flush_dns_cache_async(&mut self, ctx: &egui::Context) {
        if self.dns_cache_busy {
            return;
        }
        self.dns_cache_busy = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = flush_dns_cache();
            let _ = tx.send(BgMessage::DnsCacheFlushed(res));
            ctx_clone.request_repaint();
        });
    }

    fn refresh_process_audit(&mut self, ctx: &egui::Context) {
        if self.proc_busy {
            return;
        }
        self.proc_busy = true;
        self.proc_loaded_once = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let procs = list_running_processes();
            let startups = list_startup_items();
            let tasks = list_scheduled_tasks();
            let _ = tx.send(BgMessage::ProcessAuditRefreshed(procs, startups, tasks));
            ctx_clone.request_repaint();
        });
    }

    fn refresh_browser_audit(&mut self, ctx: &egui::Context) {
        if self.browser_audit_busy {
            return;
        }
        self.browser_audit_busy = true;
        self.browser_audit_loaded_once = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let exts = audit_browser_extensions();
            let _ = tx.send(BgMessage::BrowserAuditRefreshed(exts));
            ctx_clone.request_repaint();
        });
    }

    fn refresh_system_audit(&mut self, ctx: &egui::Context) {
        if self.system_audit_busy {
            return;
        }
        self.system_audit_busy = true;
        let yara_count = self
            .state
            .scanner
            .lock()
            .map(|s| s.yara_rules_count())
            .unwrap_or(0);
        let watcher_running = self
            .state
            .watcher
            .lock()
            .map(|w| w.running)
            .unwrap_or(false);
        let canary_running = self
            .state
            .canary
            .lock()
            .map(|c| c.is_running())
            .unwrap_or(false);
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let report = run_system_audit(yara_count, watcher_running, canary_running);
            let _ = tx.send(BgMessage::SystemAuditRefreshed(report));
            ctx_clone.request_repaint();
        });
    }

    fn start_file_inspect(&mut self, ctx: &egui::Context, path_str: String) {
        let trimmed = path_str.trim().to_string();
        if trimmed.is_empty() {
            self.set_toast("Lütfen incelenecek bir dosya seçin.", ToastKind::Error);
            return;
        }
        if self.inspect_busy {
            return;
        }
        self.inspect_busy = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = inspect_file(&PathBuf::from(&trimmed));
            let _ = tx.send(BgMessage::FileInspected(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_file_shred(&mut self, ctx: &egui::Context) {
        let trimmed = self.shred_path.trim().to_string();
        if trimmed.is_empty() {
            self.set_toast("Lütfen öğütülecek bir dosya seçin.", ToastKind::Error);
            return;
        }
        if self.shred_busy {
            return;
        }
        self.shred_busy = true;
        self.shred_confirm_armed = false;
        let passes = self.shred_passes.clamp(1, 7);
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let path = PathBuf::from(&trimmed);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| trimmed.clone());
            let res = shred_file(&path, passes).map(|bytes| (name, bytes, passes));
            let _ = tx.send(BgMessage::FileShredded(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_custom_yara_test(&mut self, ctx: &egui::Context) {
        let trimmed = self.yara_test_file_path.trim().to_string();
        if trimmed.is_empty() {
            self.set_toast("Lütfen test edilecek bir dosya seçin.", ToastKind::Error);
            return;
        }
        if self.yara_test_busy {
            return;
        }
        self.yara_test_busy = true;
        let source = self.yara_custom_source.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let path = PathBuf::from(&trimmed);
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| trimmed.clone());
            let res = YaraEngine::test_custom_rule_on_file(&source, &path)
                .map(|(rule_count, matches)| (rule_count, matches, file_name));
            let _ = tx.send(BgMessage::CustomYaraTestDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_memory_scan(&mut self, ctx: &egui::Context) {
        if self.mem_scan_busy {
            return;
        }
        let yara_rules = self
            .state
            .scanner
            .lock()
            .ok()
            .and_then(|sc| sc.yara_rules());
        self.mem_scan_busy = true;
        self.set_toast("RAM (bellek içi) taraması başlatıldı...", ToastKind::Info);
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let report = scan_running_processes_memory(yara_rules);
            let _ = tx.send(BgMessage::MemoryScanDone(report));
            ctx_clone.request_repaint();
        });
    }

    fn start_full_scan(&mut self, mode: &str) {
        let scan_inputs_opt = self
            .state
            .scanner
            .lock()
            .ok()
            .map(|sc| (sc.db.clone(), sc.whitelist_hashes(), sc.yara_rules()));
        let (db, whitelist, yara_rules) = match scan_inputs_opt {
            Some(tuple) => tuple,
            None => {
                self.set_toast("Tarayıcı kilidi alınamadı.", ToastKind::Error);
                return;
            }
        };
        let excluded_dirs = self
            .state
            .settings
            .lock()
            .map(|s| s.excluded_dirs.clone())
            .unwrap_or_default();
        match self.state.full_scan.start(
            mode.to_string(),
            db,
            whitelist,
            yara_rules,
            excluded_dirs,
            self.state.data_dir.clone(),
            self.state.total_scans.clone(),
            self.state.threats_detected.clone(),
        ) {
            Ok(()) => {
                self.active_tab = Tab::Scan;
                let label = if mode == "full" {
                    "Tam Sistem Taraması"
                } else {
                    "Hızlı Tarama"
                };
                self.set_toast(format!("{} başlatıldı.", label), ToastKind::Info);
            }
            Err(e) => self.set_toast(e, ToastKind::Error),
        }
    }

    fn start_custom_scan(&mut self, ctx: &egui::Context, target_str: String) {
        let trimmed = target_str.trim().to_string();
        if trimmed.is_empty() {
            self.set_toast("Lütfen taranacak bir dosya veya klasör seçin.", ToastKind::Error);
            return;
        }
        if self.custom_scan_busy {
            return;
        }
        self.custom_scan_busy = true;
        let scanner = self.state.scanner.clone();
        let data_dir = self.state.data_dir.clone();
        let total_scans = self.state.total_scans.clone();
        let threats_detected = self.state.threats_detected.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let started = Instant::now();
            let target = PathBuf::from(&trimmed);
            let res = match scanner.lock() {
                Ok(sc) => sc.scan_path(&target),
                Err(_) => Err("Tarayıcı kilidi alınamadı.".to_string()),
            };
            if let Ok(ref reports) = res {
                if let Ok(mut ts) = total_scans.lock() {
                    *ts += reports.len() as u64;
                }
                let t_count = reports
                    .iter()
                    .filter(|r| r.verdict != ThreatLevel::Clean)
                    .count() as u64;
                let signed_count = reports
                    .iter()
                    .filter(|r| r.digitally_signed && r.verdict == ThreatLevel::Clean)
                    .count() as u64;
                let threat_names: Vec<String> = reports
                    .iter()
                    .filter(|r| r.verdict != ThreatLevel::Clean)
                    .take(20)
                    .map(|r| r.file_name.clone())
                    .collect();
                if t_count > 0 {
                    if let Ok(mut td) = threats_detected.lock() {
                        *td += t_count;
                    }
                }
                HistoryStore::append(
                    &data_dir,
                    ScanHistoryEntry {
                        id: uuid::Uuid::new_v4().to_string(),
                        timestamp: Utc::now(),
                        mode: "custom".to_string(),
                        target: trimmed.clone(),
                        files_scanned: reports.len() as u64,
                        signed_safe_count: signed_count,
                        threats_found: t_count,
                        duration_secs: started.elapsed().as_secs(),
                        cancelled: false,
                        threat_names,
                    },
                );
            }
            let _ = tx.send(BgMessage::CustomScanDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_sig_update(&mut self, ctx: &egui::Context) {
        if self.sig_updating {
            return;
        }
        let key = self.mb_auth_key.trim().to_string();
        if !key.is_empty() {
            let _ = fs::write(self.state.data_dir.join("mb_key.txt"), &key);
        }
        self.sig_updating = true;
        self.set_toast("MalwareBazaar imzaları indiriliyor...", ToastKind::Info);
        let scanner = self.state.scanner.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let res = match scanner.lock() {
                Ok(mut sc) => sc.update_from_malwarebazaar(&key),
                Err(_) => Err("Tarayıcı kilidi alınamadı.".to_string()),
            };
            let _ = tx.send(BgMessage::SigUpdateDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_vt_lookup(&mut self, ctx: &egui::Context, sha256: String) {
        let hash = sha256.trim().to_ascii_lowercase();
        if hash.is_empty() || self.vt_pending.contains(&hash) {
            return;
        }
        let key = self.vt_api_key.trim().to_string();
        if key.is_empty() {
            self.set_toast(
                "Ayarlar sekmesinden ücretsiz VirusTotal API anahtarı girin.",
                ToastKind::Error,
            );
            return;
        }
        self.vt_pending.insert(hash.clone());
        self.set_toast(
            "VirusTotal SHA-256 itibar sorgusu gönderiliyor (dosya yüklenmez)...",
            ToastKind::Info,
        );
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = lookup_virustotal_hash(&hash, &key);
            let _ = tx.send(BgMessage::VirusTotalLookupDone(hash, res));
            ctx_clone.request_repaint();
        });
    }

    fn start_yara_update(&mut self, ctx: &egui::Context) {
        if self.yara_updating {
            return;
        }
        self.yara_updating = true;
        self.set_toast(
            "YARA Forge Core kuralları indiriliyor ve derleniyor...",
            ToastKind::Info,
        );
        let data_dir = self.state.data_dir.clone();
        let scanner = self.state.scanner.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let res = match YaraEngine::download_and_compile_yara_forge(&data_dir) {
                Ok((rules, _compiled)) => match scanner.lock() {
                    Ok(mut sc) => {
                        let loaded = sc.set_yara_rules(rules);
                        if loaded == 0 {
                            Err("YARA Forge Core kuralları belleğe yüklenemedi (0 kural).".to_string())
                        } else {
                            Ok(loaded)
                        }
                    }
                    Err(_) => Err("YARA indirildi ancak tarayıcı kilidi alınamadı.".to_string()),
                },
                Err(e) => Err(e),
            };
            let _ = tx.send(BgMessage::YaraUpdateDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_demo_scan(&mut self, ctx: &egui::Context) {
        if self.demo_scan_busy {
            return;
        }
        self.demo_scan_busy = true;
        let data_dir = self.state.data_dir.clone();
        let scanner = self.state.scanner.clone();
        let total_scans = self.state.total_scans.clone();
        let threats_detected = self.state.threats_detected.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let test_dir = data_dir.join("tests");
            let _ = fs::create_dir_all(&test_dir);
            let demo_file = test_dir.join("fatura_demo.pdf.exe");
            let content = decode_demo_payload();
            let res = if let Err(e) = fs::write(&demo_file, &content) {
                Err(format!("Test dosyası oluşturulamadı: {}", e))
            } else {
                match scanner.lock() {
                    Ok(sc) => sc.scan_file(&demo_file),
                    Err(_) => Err("Tarayıcı kilidi alınamadı.".to_string()),
                }
            };
            if let Ok(ref rep) = res {
                if let Ok(mut ts) = total_scans.lock() {
                    *ts += 1;
                }
                if rep.verdict != ThreatLevel::Clean {
                    if let Ok(mut td) = threats_detected.lock() {
                        *td += 1;
                    }
                }
            }
            let _ = tx.send(BgMessage::DemoScanDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_demo_sandbox(&mut self, ctx: &egui::Context) {
        if self.sandbox_busy {
            return;
        }
        let test_dir = self.state.data_dir.join("tests");
        let _ = fs::create_dir_all(&test_dir);
        let demo_bat = test_dir.join("sandbox_demo.bat");
        let content =
            "@echo off\r\necho Harmless payload > dropped_test.bat\r\nwhoami > nul\r\nexit /b 0\r\n";
        if let Err(e) = fs::write(&demo_bat, content) {
            self.set_toast(format!("Test betiği yazılamadı: {}", e), ToastKind::Error);
            return;
        }
        self.sandbox_path = demo_bat.to_string_lossy().to_string();
        self.sandbox_timeout = 5;
        self.active_tab = Tab::Sandbox;
        self.start_sandbox_run(ctx);
    }

    fn start_sandbox_run(&mut self, ctx: &egui::Context) {
        let trimmed = self.sandbox_path.trim().to_string();
        if trimmed.is_empty() {
            self.set_toast("Lütfen sandbox için bir dosya seçin.", ToastKind::Error);
            return;
        }
        if self.sandbox_busy {
            return;
        }
        self.sandbox_busy = true;
        self.set_toast("Dosya izole sandbox ortamında çalıştırılıyor...", ToastKind::Info);
        let data_dir = self.state.data_dir.clone();
        let timeout = self.sandbox_timeout;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let target = PathBuf::from(&trimmed);
            let res = run_in_sandbox(&data_dir, &target, timeout);
            let _ = tx.send(BgMessage::SandboxDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn add_firewall_rule(
        &mut self,
        ctx: &egui::Context,
        target_type: String,
        target: String,
        direction: String,
    ) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = fw.add_block_rule(target_type, target, direction);
            let _ = tx.send(BgMessage::FirewallRuleAdded(res));
            ctx_clone.request_repaint();
        });
    }

    fn remove_firewall_rule(&mut self, ctx: &egui::Context, id: String) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = fw.remove_rule(&id).map(|_| id);
            let _ = tx.send(BgMessage::FirewallRuleRemoved(res));
            ctx_clone.request_repaint();
        });
    }

    fn export_firewall_rules(&mut self, ctx: &egui::Context, out_path: PathBuf) {
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let path_display = out_path.to_string_lossy().to_string();
            let res = fw
                .export_rules_json(&out_path)
                .map(|count| (count, path_display));
            let _ = tx.send(BgMessage::FirewallRulesExported(res));
            ctx_clone.request_repaint();
        });
    }

    fn import_firewall_rules(&mut self, ctx: &egui::Context, in_path: PathBuf) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = fw.import_rules_json(&in_path);
            let _ = tx.send(BgMessage::FirewallRulesImported(res));
            ctx_clone.request_repaint();
        });
    }

    fn block_all_suspicious_ips(&mut self, ctx: &egui::Context) {
        if self.fw_busy {
            return;
        }
        self.fw_busy = true;
        let fw = self.state.firewall.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let res = fw.block_all_suspicious_connections();
            let _ = tx.send(BgMessage::FirewallSuspiciousBlocked(res));
            ctx_clone.request_repaint();
        });
    }

    fn quarantine_report(&mut self, report: &ScanReport) {
        let reason = report
            .findings
            .first()
            .map(|f| f.description.clone())
            .unwrap_or_else(|| "Kullanıcı tarafından karantinaya alındı".to_string());
        let res = match self.state.vault.lock() {
            Ok(v) => v.quarantine_file(
                &PathBuf::from(&report.file_path),
                reason,
                report.verdict.clone(),
            ),
            Err(_) => Err("Karantina kilidi alınamadı.".to_string()),
        };
        match res {
            Ok(entry) => {
                self.quarantined_paths.push(report.file_path.clone());
                self.refresh_quarantine();
                self.set_toast(
                    format!("'{}' AES-256 ile karantinaya alındı.", entry.file_name),
                    ToastKind::Success,
                );
            }
            Err(e) => self.set_toast(e, ToastKind::Error),
        }
    }

    fn quarantine_all_malicious(&mut self, reports: &[ScanReport]) {
        let mut quarantined_count = 0usize;
        let mut failed_count = 0usize;
        {
            let Ok(vault) = self.state.vault.lock() else {
                self.set_toast("Karantina kilidi alınamadı.", ToastKind::Error);
                return;
            };
            for report in reports {
                if self.quarantined_paths.contains(&report.file_path) {
                    continue;
                }
                let reason = report
                    .findings
                    .first()
                    .map(|f| f.description.clone())
                    .unwrap_or_else(|| "Toplu karantina ile karantinaya alındı".to_string());
                match vault.quarantine_file(
                    &PathBuf::from(&report.file_path),
                    reason,
                    report.verdict.clone(),
                ) {
                    Ok(_) => {
                        self.quarantined_paths.push(report.file_path.clone());
                        quarantined_count += 1;
                    }
                    Err(_) => {
                        failed_count += 1;
                    }
                }
            }
        }
        if quarantined_count > 0 {
            self.refresh_quarantine();
            let msg = if failed_count > 0 {
                format!(
                    "{} zararlı dosya karantinaya alındı ({} başarısız).",
                    quarantined_count, failed_count
                )
            } else {
                format!("{} zararlı dosya karantinaya alındı.", quarantined_count)
            };
            self.set_toast(msg, ToastKind::Success);
        } else if failed_count > 0 {
            self.set_toast(
                format!("{} zararlı dosya karantinaya alınamadı.", failed_count),
                ToastKind::Error,
            );
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        let (jump_tab, refresh_pressed, escape_pressed) = ctx.input(|i| {
            let mut tab: Option<Tab> = None;
            if i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift {
                if i.key_pressed(egui::Key::Num1) {
                    tab = Some(Tab::Overview);
                } else if i.key_pressed(egui::Key::Num2) {
                    tab = Some(Tab::Scan);
                } else if i.key_pressed(egui::Key::Num3) {
                    tab = Some(Tab::ProcessStartup);
                } else if i.key_pressed(egui::Key::Num4) {
                    tab = Some(Tab::BrowserAudit);
                } else if i.key_pressed(egui::Key::Num5) {
                    tab = Some(Tab::Firewall);
                } else if i.key_pressed(egui::Key::Num6) {
                    tab = Some(Tab::Sandbox);
                } else if i.key_pressed(egui::Key::Num7) {
                    tab = Some(Tab::Quarantine);
                } else if i.key_pressed(egui::Key::Num8) {
                    tab = Some(Tab::Realtime);
                } else if i.key_pressed(egui::Key::Num9) {
                    tab = Some(Tab::ReportsWhitelist);
                } else if i.key_pressed(egui::Key::Num0) {
                    tab = Some(Tab::Tools);
                }
            }
            let f5 = i.key_pressed(egui::Key::F5);
            let esc = i.key_pressed(egui::Key::Escape);
            (tab, f5, esc)
        });

        if let Some(tab) = jump_tab {
            self.active_tab = tab;
            if tab == Tab::Quarantine {
                self.refresh_quarantine();
            } else if tab == Tab::ReportsWhitelist {
                self.refresh_reports_and_whitelist();
            }
        }

        if refresh_pressed {
            match self.active_tab {
                Tab::Overview => self.refresh_system_audit(ctx),
                Tab::Firewall => self.refresh_firewall(ctx),
                Tab::ProcessStartup => self.refresh_process_audit(ctx),
                Tab::Quarantine => self.refresh_quarantine(),
                Tab::ReportsWhitelist => self.refresh_reports_and_whitelist(),
                Tab::BrowserAudit => self.refresh_browser_audit(ctx),
                _ => {}
            }
        }

        if escape_pressed {
            self.toast = None;
            self.quarantine_confirm_clear_all = false;
            self.shred_confirm_armed = false;
            self.proc_confirm_kill = None;
        }
    }

    #[cfg(windows)]
    fn update_tray_tooltip(
        &mut self,
        full_scan_active: bool,
        full_scan_status: &FullScanStatus,
        watcher_running: bool,
    ) {
        if self.last_tray_tooltip_update.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_tray_tooltip_update = Instant::now();

        let desired = if full_scan_active {
            format!(
                "AegisAV — Tarama sürüyor: {} dosya ({} tehdit)",
                full_scan_status.files_scanned, full_scan_status.threats_found
            )
        } else {
            let yara_count = self
                .state
                .scanner
                .lock()
                .map(|s| s.yara_rules_count())
                .unwrap_or(0);
            let live_label = if watcher_running { "Aktif" } else { "Kapalı" };
            format!(
                "AegisAV — Canlı Koruma: {} | YARA: {} kural",
                live_label, yara_count
            )
        };

        if desired != self.last_tray_tooltip {
            if let Some(ref tray) = self._tray_icon {
                let _ = tray.set_tooltip(Some(&desired));
            }
            self.last_tray_tooltip = desired;
        }
    }

    fn whitelist_report(&mut self, report: &ScanReport) {
        let res = match self.state.scanner.lock() {
            Ok(mut sc) => sc.add_to_whitelist(report.sha256.clone(), report.file_name.clone()),
            Err(_) => Err("Tarayıcı kilidi alınamadı.".to_string()),
        };
        match res {
            Ok(()) => {
                let hash_lower = report.sha256.to_lowercase();
                self.whitelisted_hashes.insert(hash_lower.clone());
                self.custom_scan_results
                    .retain(|r| r.sha256.to_lowercase() != hash_lower);
                if let Some(ref demo) = self.demo_scan_result {
                    if demo.sha256.to_lowercase() == hash_lower {
                        self.demo_scan_result = None;
                    }
                }
                if let Ok(sc) = self.state.scanner.lock() {
                    self.whitelist_entries = sc.list_whitelist();
                }
                self.set_toast(
                    format!("'{}' güvenli listeye (Whitelist) eklendi.", report.file_name),
                    ToastKind::Success,
                );
            }
            Err(e) => self.set_toast(e, ToastKind::Error),
        }
    }

    fn poll_bg_messages(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgMessage::CustomScanDone(res) => {
                    self.custom_scan_busy = false;
                    match res {
                        Ok(reports) => {
                            let threats = reports
                                .iter()
                                .filter(|r| r.verdict != ThreatLevel::Clean)
                                .count();
                            self.set_toast(
                                format!(
                                    "Özel tarama tamamlandı: {} dosya tarandı, {} tehdit.",
                                    reports.len(),
                                    threats
                                ),
                                if threats > 0 {
                                    ToastKind::Error
                                } else {
                                    ToastKind::Success
                                },
                            );
                            self.custom_scan_results = reports;
                            self.scan_history = HistoryStore::load(&self.state.data_dir);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::DemoScanDone(res) => {
                    self.demo_scan_busy = false;
                    match res {
                        Ok(rep) => {
                            self.set_toast(
                                format!(
                                    "Test betiği tarandı: {} (Skor: {}/100)",
                                    verdict_label(&rep.verdict),
                                    rep.score
                                ),
                                ToastKind::Info,
                            );
                            self.demo_scan_result = Some(rep);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::SandboxDone(res) => {
                    self.sandbox_busy = false;
                    match res {
                        Ok(rep) => {
                            self.set_toast(
                                format!(
                                    "Sandbox analizi bitti: {} (Skor: {}/100)",
                                    verdict_label(&rep.verdict),
                                    rep.score
                                ),
                                ToastKind::Success,
                            );
                            self.sandbox_report = Some(rep);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::SigUpdateDone(res) => {
                    self.sig_updating = false;
                    match res {
                        Ok((added, total)) => self.set_toast(
                            format!("{} yeni imza eklendi (Toplam: {} imza).", added, total),
                            ToastKind::Success,
                        ),
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::YaraUpdateDone(res) => {
                    self.yara_updating = false;
                    match res {
                        Ok(count) => self.set_toast(
                            format!(
                                "YARA Forge Core güncellendi! {} kural derlendi ve aktif edildi.",
                                count
                            ),
                            ToastKind::Success,
                        ),
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::FirewallRefreshed(overview) => {
                    self.fw_busy = false;
                    self.is_admin = overview.is_admin;
                    self.fw_overview = overview;
                }
                BgMessage::FirewallRuleAdded(res) => {
                    self.fw_busy = false;
                    match res {
                        Ok(rule) => {
                            self.fw_target_input.clear();
                            self.set_toast(
                                format!("Güvenlik duvarı kuralı eklendi: {}", rule.target),
                                ToastKind::Success,
                            );
                            self.refresh_firewall(ctx);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::FirewallRuleRemoved(res) => {
                    self.fw_busy = false;
                    match res {
                        Ok(_) => {
                            self.set_toast("Güvenlik duvarı kuralı kaldırıldı.", ToastKind::Success);
                            self.refresh_firewall(ctx);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::FirewallRulesExported(res) => match res {
                    Ok((count, path)) => {
                        self.set_toast(
                            format!("{} güvenlik duvarı kuralı dışa aktarıldı: {}", count, path),
                            ToastKind::Success,
                        );
                    }
                    Err(e) => self.set_toast(e, ToastKind::Error),
                },
                BgMessage::FirewallRulesImported(res) => {
                    self.fw_busy = false;
                    match res {
                        Ok((imported, skipped)) => {
                            self.set_toast(
                                format!(
                                    "Kurallar içe aktarıldı: {} eklendi, {} mükerrer atlandı.",
                                    imported, skipped
                                ),
                                ToastKind::Success,
                            );
                            self.refresh_firewall(ctx);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::FirewallSuspiciousBlocked(res) => {
                    self.fw_busy = false;
                    match res {
                        Ok(count) => {
                            if count > 0 {
                                self.set_toast(
                                    format!(
                                        "{} şüpheli IP adresi güvenlik duvarında engellendi.",
                                        count
                                    ),
                                    ToastKind::Success,
                                );
                            } else {
                                self.set_toast(
                                    "Engellenecek yeni şüpheli harici IP bulunamadı.",
                                    ToastKind::Info,
                                );
                            }
                            self.refresh_firewall(ctx);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::C2BlocklistUpdated(res) => {
                    self.c2_updating = false;
                    match res {
                        Ok((loaded, total)) => {
                            self.fw_overview.c2_ip_count = total;
                            self.set_toast(
                                format!(
                                    "Feodo Tracker C2 listesi güncellendi! {} IP yüklendi (toplam {} IP).",
                                    loaded, total
                                ),
                                ToastKind::Success,
                            );
                            self.refresh_firewall(ctx);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::DnsCacheInspected(entries) => {
                    self.dns_cache_busy = false;
                    self.dns_cache_scanned_once = true;
                    let total = entries.len();
                    let susp = entries.iter().filter(|e| e.suspicious).count();
                    self.dns_cache_entries = entries;
                    if susp > 0 {
                        self.set_toast(
                            format!(
                                "DNS önbelleği tarandı: {} kayıt bulundu, {} şüpheli alan adı/IP!",
                                total, susp
                            ),
                            ToastKind::Error,
                        );
                    } else {
                        self.set_toast(
                            format!("DNS önbelleği tarandı: {} temiz kayıt.", total),
                            ToastKind::Success,
                        );
                    }
                }
                BgMessage::DnsCacheFlushed(res) => {
                    self.dns_cache_busy = false;
                    match res {
                        Ok(()) => {
                            self.dns_cache_entries.clear();
                            self.set_toast(
                                "Windows DNS önbelleği başarıyla temizlendi (Flush).",
                                ToastKind::Success,
                            );
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::ProcessAuditRefreshed(procs, startups, tasks) => {
                    self.proc_busy = false;
                    self.proc_list = procs;
                    self.startup_list = startups;
                    self.scheduled_tasks = tasks;
                }
                BgMessage::BrowserAuditRefreshed(exts) => {
                    self.browser_audit_busy = false;
                    let high_count = exts.iter().filter(|e| e.risk_level == "Yüksek").count();
                    let total = exts.len();
                    self.browser_extensions = exts;
                    self.set_toast(
                        format!(
                            "Tarayıcı uzantı taraması tamamlandı: {} uzantı ({} yüksek riskli).",
                            total, high_count
                        ),
                        if high_count > 0 {
                            ToastKind::Error
                        } else {
                            ToastKind::Success
                        },
                    );
                }
                BgMessage::SystemAuditRefreshed(report) => {
                    self.system_audit_busy = false;
                    self.system_audit = Some(report);
                }
                BgMessage::FileInspected(res) => {
                    self.inspect_busy = false;
                    match res {
                        Ok(rep) => {
                            self.set_toast(
                                format!("'{}' başarıyla incelendi.", rep.file_name),
                                ToastKind::Success,
                            );
                            self.inspect_report = Some(rep);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::FileShredded(res) => {
                    self.shred_busy = false;
                    match res {
                        Ok((name, bytes, passes)) => {
                            let summary = format!(
                                "'{}' ({}) {} geçiş ile kalıcı olarak öğütüldü ve silindi.",
                                name,
                                format_bytes(bytes),
                                passes
                            );
                            self.shred_path.clear();
                            self.shred_confirm_armed = false;
                            self.shred_last_result = Some(summary.clone());
                            self.set_toast(summary, ToastKind::Success);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                BgMessage::MemoryScanDone(report) => {
                    self.mem_scan_busy = false;
                    let mb = report.bytes_scanned as f64 / (1024.0 * 1024.0);
                    if report.hits.is_empty() {
                        self.set_toast(
                            format!(
                                "RAM taraması tamamlandı: {} süreç, {} bölge ({:.2} MB) — temiz.",
                                report.processes_scanned, report.regions_scanned, mb
                            ),
                            ToastKind::Success,
                        );
                    } else {
                        self.set_toast(
                            format!(
                                "RAM taramasında {} adet bellek içi tehdit tespit edildi!",
                                report.hits.len()
                            ),
                            ToastKind::Error,
                        );
                    }
                    self.mem_scan_report = Some(report);
                }
                BgMessage::CustomYaraTestDone(res) => {
                    self.yara_test_busy = false;
                    match &res {
                        Ok((rule_count, matches, file_name)) => {
                            if matches.is_empty() {
                                self.set_toast(
                                    format!(
                                        "YARA testi tamamlandı ({} kural, '{}'): Eşleşme bulunmadı.",
                                        rule_count, file_name
                                    ),
                                    ToastKind::Info,
                                );
                            } else {
                                self.set_toast(
                                    format!(
                                        "YARA eşleşmesi bulundu ({}): {}",
                                        file_name,
                                        matches.join(", ")
                                    ),
                                    ToastKind::Success,
                                );
                            }
                        }
                        Err(e) => self.set_toast(e.clone(), ToastKind::Error),
                    }
                    self.yara_test_result = Some(res);
                }
                BgMessage::VirusTotalLookupDone(hash, res) => {
                    self.vt_pending.remove(&hash);
                    match res {
                        Ok(report) => {
                            if !report.found {
                                self.set_toast(
                                    "VirusTotal: Bu SHA-256 için kayıt bulunamadı.",
                                    ToastKind::Info,
                                );
                            } else if report.malicious > 0 {
                                let label_suffix = report
                                    .threat_label
                                    .as_ref()
                                    .map(|l| format!(" [{}]", l))
                                    .unwrap_or_default();
                                self.set_toast(
                                    format!(
                                        "VirusTotal: {}/{} motor zararlı tespit etti{}",
                                        report.malicious, report.total_engines, label_suffix
                                    ),
                                    ToastKind::Error,
                                );
                            } else if report.suspicious > 0 {
                                self.set_toast(
                                    format!(
                                        "VirusTotal: {}/{} motor şüpheli işaretledi.",
                                        report.suspicious, report.total_engines
                                    ),
                                    ToastKind::Info,
                                );
                            } else {
                                self.set_toast(
                                    format!(
                                        "VirusTotal: 0/{} Temiz.",
                                        report.total_engines
                                    ),
                                    ToastKind::Success,
                                );
                            }
                            self.vt_cache.insert(hash, report);
                        }
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
            }
        }
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Trigger direct GUI scan if launched via --scan-gui <path>
        if let Some(target_path) = self.pending_initial_scan.take() {
            self.active_tab = Tab::Scan;
            self.custom_scan_path = target_path.clone();
            self.start_custom_scan(ctx, target_path);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        // Handle system tray menu actions
        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayAction::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::QuickScan => {
                    self.active_tab = Tab::Scan;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    self.start_full_scan("quick");
                }
                TrayAction::Quit => {
                    self.force_quit.store(true, Ordering::SeqCst);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        // Minimize to system tray instead of exiting when user clicks window close (X)
        if ctx.input(|i| i.viewport().close_requested()) {
            let minimize_to_tray = self
                .state
                .settings
                .lock()
                .map(|s| s.minimize_to_tray_on_close)
                .unwrap_or(true);
            if !self.force_quit.load(Ordering::SeqCst) && minimize_to_tray {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        self.poll_bg_messages(ctx);

        // Keyboard shortcuts: Ctrl+1..0 tab switch, F5 refresh active tab, Escape dismiss/cancel
        self.handle_keyboard_shortcuts(ctx);

        // Expire toast after 5 seconds
        if let Some(ref t) = self.toast {
            if t.created_at.elapsed() > Duration::from_secs(5) {
                self.toast = None;
            }
        }

        let full_scan_status = self.state.full_scan.get_status();
        let full_scan_active =
            full_scan_status.running && !full_scan_status.cancelled && !full_scan_status.finished;
        if full_scan_active {
            self.full_scan_was_running = true;
        } else if self.full_scan_was_running && full_scan_status.finished {
            self.full_scan_was_running = false;
            self.scan_history = HistoryStore::load(&self.state.data_dir);
        }
        let watcher_running = self
            .state
            .watcher
            .lock()
            .map(|w| w.running)
            .unwrap_or(false);
        let canary_running = self
            .state
            .canary
            .lock()
            .map(|c| c.is_running())
            .unwrap_or(false);

        #[cfg(windows)]
        self.update_tray_tooltip(full_scan_active, &full_scan_status, watcher_running);

        // Keep live UI smooth while background operations are active
        if full_scan_active
            || self.custom_scan_busy
            || self.mem_scan_busy
            || self.sandbox_busy
            || self.sig_updating
            || self.yara_updating
            || self.fw_busy
            || self.proc_busy
            || self.browser_audit_busy
            || self.system_audit_busy
            || self.demo_scan_busy
            || self.inspect_busy
            || self.shred_busy
        {
            ctx.request_repaint_after(Duration::from_millis(120));
        } else if watcher_running || canary_running || self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_millis(800));
        }

        // Left Sidebar
        egui::SidePanel::left("aegis_sidebar")
            .resizable(false)
            .exact_width(236.0)
            .frame(
                egui::Frame::none()
                    .fill(BG_SIDEBAR)
                    .inner_margin(egui::Margin::symmetric(14.0, 18.0))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui, watcher_running, full_scan_active);
            });

        // Main Content Area
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_APP)
                    .inner_margin(egui::Margin::symmetric(24.0, 20.0)),
            )
            .show(ctx, |ui| {
                // Toast banner at top if present
                if let Some(ref toast) = self.toast {
                    let (bg, border, icon) = match toast.kind {
                        ToastKind::Success => (
                            egui::Color32::from_rgb(16, 48, 38),
                            ACCENT_GREEN,
                            "✓",
                        ),
                        ToastKind::Error => (
                            egui::Color32::from_rgb(56, 22, 26),
                            ACCENT_RED,
                            "✕",
                        ),
                        ToastKind::Info => (
                            egui::Color32::from_rgb(20, 38, 58),
                            ACCENT_CYAN,
                            "ℹ",
                        ),
                    };
                    egui::Frame::none()
                        .fill(bg)
                        .stroke(egui::Stroke::new(1.0_f32, border))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(border, egui::RichText::new(icon).strong());
                                ui.colored_label(TEXT_PRIMARY, &toast.message);
                            });
                        });
                    ui.add_space(10.0);
                }

                egui::ScrollArea::vertical()
                    .id_salt("main_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.active_tab {
                        Tab::Overview => self.render_overview(ui, ctx, &full_scan_status),
                        Tab::Scan => self.render_scan_tab(ui, ctx, &full_scan_status),
                        Tab::ProcessStartup => self.render_process_startup_tab(ui, ctx),
                        Tab::BrowserAudit => self.render_browser_audit_tab(ui, ctx),
                        Tab::Firewall => self.render_firewall_tab(ui, ctx),
                        Tab::Sandbox => self.render_sandbox_tab(ui, ctx),
                        Tab::Quarantine => self.render_quarantine_tab(ui),
                        Tab::Realtime => self.render_realtime_tab(ui),
                        Tab::ReportsWhitelist => self.render_reports_whitelist_tab(ui),
                        Tab::Tools => self.render_tools_tab(ui, ctx),
                        Tab::Settings => self.render_settings_tab(ui),
                    });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        #[cfg(windows)]
        {
            // Explicitly drop tray icon immediately so no ghost icon lingers
            self._tray_icon.take();
        }
    }
}

impl AegisApp {
    fn render_sidebar(&mut self, ui: &mut egui::Ui, watcher_running: bool, scan_running: bool) {
        // Brand Header with Logo
        ui.horizontal(|ui| {
            if let Some(ref tex) = self.logo_texture {
                ui.add(
                    egui::Image::new((tex.id(), egui::vec2(44.0, 44.0)))
                        .rounding(egui::Rounding::same(8.0)),
                );
            }
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("AegisAV")
                        .size(20.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new("Yerel Rust Antivirüs")
                        .size(11.5)
                        .color(ACCENT_CYAN),
                );
            });
        });

        ui.add_space(12.0);

        // Live Protection Status Pill
        let (pill_bg, pill_col, pill_txt) = if watcher_running {
            (
                egui::Color32::from_rgb(14, 46, 38),
                ACCENT_GREEN,
                "● Canlı Koruma Aktif",
            )
        } else {
            (
                egui::Color32::from_rgb(52, 24, 24),
                ACCENT_RED,
                "● Canlı Koruma Kapalı",
            )
        };
        egui::Frame::none()
            .fill(pill_bg)
            .stroke(egui::Stroke::new(1.0_f32, pill_col))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::symmetric(10.0, 7.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.colored_label(pill_col, egui::RichText::new(pill_txt).size(12.5).strong());
            });

        ui.add_space(18.0);
        ui.label(
            egui::RichText::new("MENÜ")
                .size(10.5)
                .strong()
                .color(TEXT_MUTED),
        );
        ui.add_space(6.0);

        let nav_items = [
            (Tab::Overview, "🛡  Genel Bakış"),
            (
                Tab::Scan,
                if scan_running {
                    "🔍  Tam & Özel Tarama (Aktif)"
                } else {
                    "🔍  Tam & Özel Tarama"
                },
            ),
            (Tab::ProcessStartup, "📊  Süreç & Başlangıç"),
            (Tab::BrowserAudit, "🌐  Tarayıcı Denetimi"),
            (Tab::Firewall, "🧱  Güvenlik Duvarı"),
            (Tab::Sandbox, "📦  İzole Sandbox (Home)"),
            (Tab::Quarantine, "🔒  Karantina Kasası"),
            (Tab::Realtime, "⚡  Canlı Koruma"),
            (Tab::ReportsWhitelist, "📋  Raporlar & Güvenli Liste"),
            (Tab::Tools, "🛠  Araçlar"),
            (Tab::Settings, "⚙  Ayarlar"),
        ];

        for (tab, label) in nav_items {
            let selected = self.active_tab == tab;
            let fill = if selected {
                egui::Color32::from_rgb(30, 58, 95)
            } else {
                egui::Color32::TRANSPARENT
            };
            let stroke = if selected {
                egui::Stroke::new(1.0_f32, ACCENT_BLUE)
            } else {
                egui::Stroke::NONE
            };
            let text_col = if selected {
                TEXT_PRIMARY
            } else {
                TEXT_MUTED
            };

            let btn = egui::Button::new(
                egui::RichText::new(label)
                    .size(13.5)
                    .color(text_col)
                    .strong(),
            )
            .fill(fill)
            .stroke(stroke)
            .rounding(egui::Rounding::same(8.0))
            .min_size(egui::vec2(ui.available_width(), 38.0));

            if ui.add(btn).clicked() {
                self.active_tab = tab;
                if tab == Tab::Quarantine {
                    self.refresh_quarantine();
                } else if tab == Tab::ReportsWhitelist {
                    self.refresh_reports_and_whitelist();
                }
            }
            ui.add_space(4.0);
        }

        // Bottom info
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.label(
                egui::RichText::new("Ctrl+1..9 • F5 Yenile")
                    .size(10.0)
                    .color(TEXT_MUTED),
            );
            ui.label(
                egui::RichText::new("v2.0 • Rust Antivirüs")
                    .size(11.0)
                    .color(TEXT_MUTED),
            );
            let admin_txt = if self.is_admin {
                "Yetki: Yönetici (Admin)"
            } else {
                "Yetki: Standart Kullanıcı"
            };
            let admin_col = if self.is_admin {
                ACCENT_GREEN
            } else {
                ACCENT_AMBER
            };
            ui.label(egui::RichText::new(admin_txt).size(11.5).color(admin_col));
            ui.separator();
        });
    }

    fn render_overview(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        full_scan: &FullScanStatus,
    ) {
        page_header(
            ui,
            "Genel Bakış",
            "Gerçek zamanlı sistem güvenliği, hızlı işlemler ve güvenli test laboratuvarı",
        );

        let total_scans = self.state.total_scans.lock().map(|v| *v).unwrap_or(0);
        let threats_detected = self.state.threats_detected.lock().map(|v| *v).unwrap_or(0);
        let quarantine_count = self.quarantine_items.len();
        let (sig_count, yara_count) = self
            .state
            .scanner
            .lock()
            .map(|s| (s.signature_count(), s.yara_rules_count()))
            .unwrap_or((0, 0));
        let fw_count = self.fw_overview.rules.len();
        let (watcher_running, watched_len) = self
            .state
            .watcher
            .lock()
            .map(|w| (w.running, w.watched_dirs.len()))
            .unwrap_or((false, 0));

        // Live Stat Cards Grid
        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "Canlı Koruma",
                if watcher_running { "AKTİF" } else { "KAPALI" },
                &format!("{} klasör izleniyor", watched_len),
                if watcher_running {
                    ACCENT_GREEN
                } else {
                    ACCENT_RED
                },
            );
            stat_card(
                &mut cols[1],
                "Toplam Tarama",
                &format_num(total_scans),
                "Taranan dosya sayısı",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[2],
                "Tespit Edilen Tehdit",
                &format_num(threats_detected),
                "Zararlı / Şüpheli kayıt",
                if threats_detected > 0 {
                    ACCENT_RED
                } else {
                    ACCENT_GREEN
                },
            );
            stat_card(
                &mut cols[3],
                "Karantina Kasası",
                &quarantine_count.to_string(),
                "AES-256-GCM şifreli dosya",
                ACCENT_AMBER,
            );
        });

        ui.add_space(10.0);

        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "YARA Forge Core",
                &if yara_count > 0 {
                    format_num(yara_count as u64)
                } else {
                    "Yüklü Değil".to_string()
                },
                if yara_count > 0 {
                    "Derlenmiş YARA-X kuralı aktif"
                } else {
                    "Aşağıdan YARA Forge Core indirin"
                },
                if yara_count > 0 {
                    ACCENT_GREEN
                } else {
                    ACCENT_AMBER
                },
            );
            stat_card(
                &mut cols[1],
                "İmza Veritabanı",
                &format_num(sig_count as u64),
                "Yerel + MalwareBazaar SHA-256",
                ACCENT_BLUE,
            );
            stat_card(
                &mut cols[2],
                "Firewall Kuralları",
                &fw_count.to_string(),
                "Aktif AegisAV engelleme kuralı",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[3],
                "Yetki Durumu",
                if self.is_admin { "Yönetici" } else { "Standart" },
                if self.is_admin {
                    "Tüm güvenlik duvarı yetkileri açık"
                } else {
                    "Firewall için Yönetici olarak açın"
                },
                if self.is_admin {
                    ACCENT_GREEN
                } else {
                    ACCENT_AMBER
                },
            );
        });

        ui.add_space(18.0);

        // System Security Score & Health Audit Card
        let mut usb_scan_target: Option<String> = None;
        let mut trigger_audit_refresh = false;
        let mut quick_fix_realtime = false;
        let mut quick_fix_canary = false;
        let mut quick_fix_yara = false;
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("Sistem Güvenlik Skoru & Sağlık Denetimi")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Hosts bütünlüğü, UAC, Windows Güvenlik Duvarı, YARA motoru, canlı koruma ve USB sürücü denetimi",
                        )
                        .size(12.0)
                        .color(TEXT_MUTED),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let refresh_lbl = if self.system_audit_busy {
                        "⏳ Denetleniyor..."
                    } else {
                        "🔄 Denetimi Yenile"
                    };
                    if accent_button(ui, refresh_lbl, ACCENT_CYAN, !self.system_audit_busy)
                        .clicked()
                    {
                        trigger_audit_refresh = true;
                    }

                    ui.add_space(8.0);

                    if let Some(ref rep) = self.system_audit {
                        let (badge_col, badge_bg, grade_lbl) = if rep.score >= 80 {
                            (
                                ACCENT_GREEN,
                                egui::Color32::from_rgb(16, 48, 38),
                                "GÜVENLİ",
                            )
                        } else if rep.score >= 50 {
                            (
                                ACCENT_AMBER,
                                egui::Color32::from_rgb(56, 42, 16),
                                "ORTA",
                            )
                        } else {
                            (
                                ACCENT_RED,
                                egui::Color32::from_rgb(56, 22, 26),
                                "RİSKLİ",
                            )
                        };
                        egui::Frame::none()
                            .fill(badge_bg)
                            .stroke(egui::Stroke::new(1.5_f32, badge_col))
                            .rounding(egui::Rounding::same(8.0))
                            .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} / 100  •  {}",
                                        rep.score, grade_lbl
                                    ))
                                    .size(14.5)
                                    .strong()
                                    .color(badge_col),
                                );
                            });
                    }
                });
            });

            if let Some(ref rep) = self.system_audit {
                // Removable USB Drive Banner (if any mounted)
                if !rep.removable_drives.is_empty() {
                    ui.add_space(12.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(18, 42, 62))
                        .stroke(egui::Stroke::new(1.2_f32, ACCENT_CYAN))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "🔌 Çıkarılabilir USB Sürücü Algılandı: {}",
                                        rep.removable_drives.join(", ")
                                    ))
                                    .size(13.5)
                                    .strong()
                                    .color(ACCENT_CYAN),
                                );
                                ui.add_space(8.0);
                                for drive in &rep.removable_drives {
                                    let btn_lbl = if rep.removable_drives.len() == 1 {
                                        format!("🔍 USB Diski Tara ({})", drive)
                                    } else {
                                        format!("🔍 {} USB Diski Tara", drive)
                                    };
                                    if accent_button(
                                        ui,
                                        &btn_lbl,
                                        ACCENT_BLUE,
                                        !self.custom_scan_busy,
                                    )
                                    .clicked()
                                    {
                                        usb_scan_target = Some(drive.clone());
                                    }
                                }
                            });
                        });
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                // Individual Check Rows
                for check in &rep.checks {
                    let (icon, col) = if check.passed {
                        ("✓", ACCENT_GREEN)
                    } else if check.points > 0 {
                        ("⚠", ACCENT_AMBER)
                    } else {
                        ("⚠", ACCENT_RED)
                    };
                    egui::Frame::none()
                        .fill(BG_CARD_ALT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    col,
                                    egui::RichText::new(icon).size(14.0).strong(),
                                );
                                ui.label(
                                    egui::RichText::new(&check.name)
                                        .size(13.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if !check.passed {
                                            if check.name.contains("AegisAV Canlı Koruma") {
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            egui::RichText::new("Aç")
                                                                .size(11.5)
                                                                .strong()
                                                                .color(egui::Color32::WHITE),
                                                        )
                                                        .fill(ACCENT_GREEN)
                                                        .rounding(egui::Rounding::same(5.0)),
                                                    )
                                                    .clicked()
                                                {
                                                    quick_fix_realtime = true;
                                                }
                                                ui.add_space(6.0);
                                            } else if check
                                                .name
                                                .contains("Fidye Yazılımı Yem Kalkanı")
                                            {
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            egui::RichText::new("Aç")
                                                                .size(11.5)
                                                                .strong()
                                                                .color(egui::Color32::WHITE),
                                                        )
                                                        .fill(ACCENT_GREEN)
                                                        .rounding(egui::Rounding::same(5.0)),
                                                    )
                                                    .clicked()
                                                {
                                                    quick_fix_canary = true;
                                                }
                                                ui.add_space(6.0);
                                            } else if check.name.contains("YARA Forge Core") {
                                                let lbl = if self.yara_updating {
                                                    "İndiriliyor..."
                                                } else {
                                                    "İndir"
                                                };
                                                if ui
                                                    .add_enabled(
                                                        !self.yara_updating,
                                                        egui::Button::new(
                                                            egui::RichText::new(lbl)
                                                                .size(11.5)
                                                                .strong()
                                                                .color(egui::Color32::WHITE),
                                                        )
                                                        .fill(ACCENT_BLUE)
                                                        .rounding(egui::Rounding::same(5.0)),
                                                    )
                                                    .clicked()
                                                {
                                                    quick_fix_yara = true;
                                                }
                                                ui.add_space(6.0);
                                            }
                                        }
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}/{} puan",
                                                check.points, check.max_points
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(col),
                                        );
                                    },
                                );
                            });
                            ui.label(
                                egui::RichText::new(&check.details)
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                    ui.add_space(5.0);
                }

                if !rep.suspicious_hosts.is_empty() {
                    ui.add_space(4.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(56, 22, 26))
                        .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new(format!(
                                    "Şüpheli Hosts Kayıtları ({}):",
                                    rep.suspicious_hosts.len()
                                ))
                                .size(12.5)
                                .strong()
                                .color(ACCENT_RED),
                            );
                            for entry in rep.suspicious_hosts.iter().take(6) {
                                ui.label(
                                    egui::RichText::new(format!("• {}", entry))
                                        .size(11.5)
                                        .color(TEXT_PRIMARY),
                                );
                            }
                        });
                }

                ui.add_space(4.0);
                let local_time: DateTime<Local> = rep.audited_at.into();
                ui.label(
                    egui::RichText::new(format!(
                        "Son denetim: {}",
                        local_time.format("%H:%M:%S")
                    ))
                    .size(11.0)
                    .color(TEXT_MUTED),
                );
            } else {
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new("Sistem güvenlik denetimi çalıştırılıyor...")
                        .color(TEXT_MUTED),
                );
            }
        });

        if quick_fix_realtime {
            let dirs = if !self.realtime_dir_input.trim().is_empty() {
                vec![PathBuf::from(self.realtime_dir_input.trim())]
            } else {
                let mut d = Vec::new();
                if let Some(dl) = dirs::download_dir() {
                    d.push(dl);
                }
                if let Some(desk) = dirs::desktop_dir() {
                    d.push(desk);
                }
                d
            };
            let res = self
                .state
                .watcher
                .lock()
                .map_err(|_| "Kilit hatası".to_string())
                .and_then(|mut w| {
                    w.start(
                        dirs,
                        self.state.scanner.clone(),
                        self.state.vault.clone(),
                        self.state.events.clone(),
                        self.state.auto_quarantine.clone(),
                        self.state.total_scans.clone(),
                        self.state.threats_detected.clone(),
                        self.state.settings.clone(),
                    )
                });
            match res {
                Ok(()) => {
                    self.set_toast("Canlı koruma başlatıldı.", ToastKind::Success);
                    trigger_audit_refresh = true;
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }
        if quick_fix_canary {
            let res = self
                .state
                .canary
                .lock()
                .map_err(|_| "Canary kilidi alınamadı.".to_string())
                .and_then(|mut c| {
                    c.start(
                        self.state.events.clone(),
                        self.state.threats_detected.clone(),
                        self.state.settings.clone(),
                    )
                });
            match res {
                Ok(()) => {
                    self.set_toast(
                        "Fidye Yazılımı Yem Kalkanı (Canary Shield) başlatıldı.",
                        ToastKind::Success,
                    );
                    trigger_audit_refresh = true;
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }
        if quick_fix_yara {
            self.start_yara_update(ctx);
        }

        if trigger_audit_refresh {
            self.refresh_system_audit(ctx);
        }
        if let Some(drive) = usb_scan_target {
            self.custom_scan_path = drive.clone();
            self.active_tab = Tab::Scan;
            self.start_custom_scan(ctx, drive);
        }

        ui.add_space(16.0);

        // Quick Actions Card
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Hızlı Güvenlik İşlemleri")
                    .size(16.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Sisteminizi hızlıca tarayın veya güncel zararlı yazılım SHA-256 imzalarını indirin.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.horizontal_wrapped(|ui| {
                if accent_button(ui, "⚡ Hızlı Tarama", ACCENT_BLUE, !full_scan.running).clicked()
                {
                    self.start_full_scan("quick");
                }
                if accent_button(
                    ui,
                    "🛡 Tam Sistem Taraması",
                    ACCENT_CYAN,
                    !full_scan.running,
                )
                .clicked()
                {
                    self.start_full_scan("full");
                }
                let yara_label = if self.yara_updating {
                    "⏳ YARA Forge İndiriliyor..."
                } else {
                    "🧬 YARA Forge Core İndir / Güncelle"
                };
                if accent_button(ui, yara_label, ACCENT_GREEN, !self.yara_updating).clicked() {
                    self.start_yara_update(ctx);
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("MalwareBazaar Auth-Key:")
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.mb_auth_key)
                        .password(true)
                        .hint_text("bazaar.abuse.ch üzerinden ücretsiz Auth-Key alabilirsin")
                        .desired_width(310.0),
                )
                .on_hover_text("bazaar.abuse.ch üzerinden ücretsiz Auth-Key alabilirsin");

                let mb_label = if self.sig_updating {
                    "⏳ MalwareBazaar Güncelleniyor..."
                } else {
                    "🔄 MalwareBazaar Güncelle"
                };
                if accent_button(ui, mb_label, ACCENT_BLUE, !self.sig_updating)
                    .on_hover_text("bazaar.abuse.ch üzerinden ücretsiz Auth-Key alabilirsin")
                    .clicked()
                {
                    self.start_sig_update(ctx);
                }
            });
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "İpucu: bazaar.abuse.ch üzerinden ücretsiz Auth-Key alabilirsin. Anahtar %LOCALAPPDATA%\\AegisAV\\mb_key.txt dosyasında saklanır.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );
        });

        ui.add_space(16.0);

        // Safe Test Lab Card
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Güvenli Test Laboratuvarı")
                    .size(16.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Gerçek zararlı yazılım indirmeden AegisAV sezgisel tarayıcısını ve Windows Home izole sandbox motorunu test edin.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.horizontal_wrapped(|ui| {
                let s_lbl = if self.demo_scan_busy {
                    "⏳ Test Çalışıyor..."
                } else {
                    "🧪 Şüpheli Betik Testi"
                };
                if accent_button(ui, s_lbl, ACCENT_AMBER, !self.demo_scan_busy).clicked() {
                    self.start_demo_scan(ctx);
                }
                let sb_lbl = if self.sandbox_busy {
                    "⏳ Sandbox Çalışıyor..."
                } else {
                    "📦 Sandbox Davranış Testi"
                };
                if accent_button(ui, sb_lbl, ACCENT_BLUE, !self.sandbox_busy).clicked() {
                    self.start_demo_sandbox(ctx);
                }
            });

            if let Some(rep) = self.demo_scan_result.clone() {
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                let already_q = self.quarantined_paths.contains(&rep.file_path);
                let sha_lower = rep.sha256.to_ascii_lowercase();
                let vt_rep = self.vt_cache.get(&sha_lower);
                let vt_busy = self.vt_pending.contains(&sha_lower);
                match render_scan_report_row(ui, &rep, already_q, vt_rep, vt_busy) {
                    ReportRowAction::Quarantine => self.quarantine_report(&rep),
                    ReportRowAction::Whitelist => self.whitelist_report(&rep),
                    ReportRowAction::VirusTotal => self.start_vt_lookup(ctx, rep.sha256.clone()),
                    ReportRowAction::None => {}
                }
            }
        });
    }

    fn render_scan_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        full_scan: &FullScanStatus,
    ) {
        page_header(
            ui,
            "Tam & Özel Tarama",
            "Çok çekirdekli yüksek hızlı tarama, Authenticode imza doğrulaması ve sezgisel analiz",
        );

        // System Scan Controls
        card_frame(ui, |ui| {
            let is_actively_running =
                full_scan.running && !full_scan.cancelled && !full_scan.finished;
            ui.horizontal_wrapped(|ui| {
                if accent_button(ui, "⚡ Hızlı Tarama", ACCENT_BLUE, !is_actively_running).clicked()
                {
                    self.start_full_scan("quick");
                }
                if accent_button(
                    ui,
                    "🛡 Tam Sistem Taraması",
                    ACCENT_CYAN,
                    !is_actively_running,
                )
                .clicked()
                {
                    self.start_full_scan("full");
                }
                if accent_button(ui, "⏹ Durdur", ACCENT_RED, is_actively_running).clicked() {
                    self.state.full_scan.cancel();
                    self.set_toast("Tarama durduruldu.", ToastKind::Info);
                }
                ui.add_space(6.0);
                let clear_btn = ui.add_enabled(
                    !is_actively_running,
                    egui::Button::new(
                        egui::RichText::new("🧹 Önbelleği Temizle")
                            .size(12.5)
                            .color(TEXT_PRIMARY),
                    )
                    .fill(BG_CARD_ALT)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(6.0),
                );
                if clear_btn.clicked() {
                    match ScanCache::clear(&self.state.data_dir) {
                        Ok(()) => self.set_toast(
                            "Tarama önbelleği temizlendi. Sonraki tarama tüm dosyaları sıfırdan inceleyecek.",
                            ToastKind::Success,
                        ),
                        Err(e) => self.set_toast(
                            format!("Önbellek temizlenemedi: {}", e),
                            ToastKind::Error,
                        ),
                    }
                }
            });

            if is_actively_running || full_scan.finished || full_scan.files_scanned > 0 {
                ui.add_space(14.0);
                let mode_str = match full_scan.mode.as_str() {
                    "full" => "Tam Sistem Taraması",
                    "quick" => "Hızlı Tarama",
                    _ => "Tarama",
                };
                let status_txt = if is_actively_running {
                    format!("{} devam ediyor...", mode_str)
                } else if full_scan.cancelled {
                    format!("{} kullanıcı tarafından durduruldu.", mode_str)
                } else {
                    format!("{} tamamlandı.", mode_str)
                };

                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(status_txt).strong().color(TEXT_PRIMARY));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("Geçen Süre: {} sn", full_scan.elapsed_secs))
                                .color(ACCENT_CYAN),
                        );
                    });
                });

                // Render animated blue progress bar ONLY while actively running
                if is_actively_running {
                    ui.add_space(6.0);
                    let t = ctx.input(|i| i.time);
                    let progress = ((t * 0.35).fract() as f32).clamp(0.15, 0.95);
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .desired_height(10.0)
                            .animate(true),
                    );
                } else if full_scan.finished && !full_scan.cancelled {
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(1.0)
                            .desired_height(10.0)
                            .fill(ACCENT_GREEN)
                            .animate(false),
                    );
                }

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    mini_metric(ui, "Taranan Dosya", &format_num(full_scan.files_scanned), ACCENT_CYAN);
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "Önbellekten (RAM)",
                        &format_num(full_scan.cached_hits),
                        ACCENT_BLUE,
                    );
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "İmzalı Güvenli",
                        &format_num(full_scan.signed_safe_count),
                        ACCENT_GREEN,
                    );
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "Tespit Edilen Tehdit",
                        &format_num(full_scan.threats_found),
                        if full_scan.threats_found > 0 {
                            ACCENT_RED
                        } else {
                            ACCENT_GREEN
                        },
                    );
                    ui.add_space(16.0);
                    mini_metric(ui, "Atlanan", &format_num(full_scan.skipped_files), TEXT_MUTED);
                });

                if !full_scan.current_file.is_empty() && is_actively_running {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Şu an: {}",
                            truncate_path(&full_scan.current_file, 105)
                        ))
                        .size(11.5)
                        .color(TEXT_MUTED),
                    );
                }
            }
        });

        ui.add_space(14.0);

        // In-Memory (RAM) Process Scanner Card
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("🧠 RAM (Bellek İçi) Taraması")
                            .size(15.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Çalışan süreçlerin yürütülebilir RAM bölgelerini YARA-X ile tarayarak dosyasız (fileless) zararlıları ve shellcode enjeksiyonlarını tespit eder.",
                        )
                        .size(12.0)
                        .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.mem_scan_busy {
                        "⏳ RAM Taranıyor..."
                    } else {
                        "🧠 RAM Taraması Başlat"
                    };
                    if accent_button(ui, lbl, ACCENT_CYAN, !self.mem_scan_busy).clicked() {
                        self.start_memory_scan(ctx);
                    }
                });
            });

            if self.mem_scan_busy {
                ui.add_space(10.0);
                let t = ctx.input(|i| i.time);
                let progress = ((t * 0.45).fract() as f32).clamp(0.15, 0.95);
                ui.add(
                    egui::ProgressBar::new(progress)
                        .desired_height(8.0)
                        .animate(true),
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("Çalışan süreçlerin yürütülebilir bellek bölgeleri taranıyor...")
                        .size(11.5)
                        .color(ACCENT_CYAN),
                );
            } else if let Some(rep) = self.mem_scan_report.clone() {
                ui.add_space(10.0);
                let scanned_mb = rep.bytes_scanned as f64 / (1024.0 * 1024.0);
                ui.horizontal_wrapped(|ui| {
                    mini_metric(
                        ui,
                        "Taranan Süreç",
                        &format!("{} (Atlanan: {})", rep.processes_scanned, rep.processes_skipped),
                        ACCENT_CYAN,
                    );
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "Taranan Bölge",
                        &format_num(rep.regions_scanned as u64),
                        ACCENT_BLUE,
                    );
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "Taranan Bellek",
                        &format!("{:.2} MB", scanned_mb),
                        TEXT_PRIMARY,
                    );
                    ui.add_space(16.0);
                    mini_metric(
                        ui,
                        "Süre",
                        &format!("{} ms", rep.duration_ms),
                        TEXT_MUTED,
                    );
                });

                ui.add_space(8.0);
                if rep.hits.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "✅ Bellek içi zararlı veya şüpheli YARA eşleşmesi tespit edilmedi.",
                        )
                        .size(12.5)
                        .strong()
                        .color(ACCENT_GREEN),
                    );
                } else {
                    ui.label(
                        egui::RichText::new(format!(
                            "⚠ {} adet bellek içi tehdit tespit edildi!",
                            rep.hits.len()
                        ))
                        .size(13.0)
                        .strong()
                        .color(ACCENT_RED),
                    );
                    ui.add_space(6.0);
                    let mut kill_req: Option<(u32, String)> = None;
                    for hit in &rep.hits {
                        egui::Frame::none()
                            .fill(BG_CARD_ALT)
                            .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                            .rounding(6.0)
                            .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "PID {} — {}",
                                                    hit.pid, hit.process_name
                                                ))
                                                .strong()
                                                .color(ACCENT_RED),
                                            );
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "Adres: {} ({})",
                                                    hit.region_address,
                                                    format_bytes(hit.region_size as u64)
                                                ))
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                            );
                                        });
                                        if !hit.process_path.is_empty() {
                                            ui.label(
                                                egui::RichText::new(truncate_path(
                                                    &hit.process_path,
                                                    96,
                                                ))
                                                .size(11.0)
                                                .color(TEXT_MUTED),
                                            );
                                        }
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Eşleşen YARA Kuralları: {}",
                                                hit.matched_rules.join(", ")
                                            ))
                                            .size(11.5)
                                            .color(ACCENT_AMBER),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if accent_button(
                                                ui,
                                                "⛔ Süreci Sonlandır",
                                                ACCENT_RED,
                                                true,
                                            )
                                            .clicked()
                                            {
                                                kill_req =
                                                    Some((hit.pid, hit.process_name.clone()));
                                            }
                                        },
                                    );
                                });
                            });
                        ui.add_space(6.0);
                    }
                    if let Some((pid, name)) = kill_req {
                        match terminate_process(pid) {
                            Ok(()) => self.set_toast(
                                format!("Süreç sonlandırıldı: {} (PID {})", name, pid),
                                ToastKind::Success,
                            ),
                            Err(e) => self.set_toast(
                                format!("Süreç sonlandırılamadı ({}): {}", pid, e),
                                ToastKind::Error,
                            ),
                        }
                    }
                }
            }
        });

        ui.add_space(14.0);

        // Custom File / Folder Scan Card
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Özel Dosya veya Klasör Tara")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_scan_path)
                        .hint_text("Taranacak dosya veya klasör yolunu seçin...")
                        .desired_width(ui.available_width() - 310.0),
                );
                if ui.button("📄 Dosya Seç...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.custom_scan_path = p.to_string_lossy().to_string();
                    }
                }
                if ui.button("📁 Klasör Seç...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.custom_scan_path = p.to_string_lossy().to_string();
                    }
                }
                let lbl = if self.custom_scan_busy {
                    "⏳ Taranıyor..."
                } else {
                    "🔍 Tara"
                };
                if accent_button(ui, lbl, ACCENT_GREEN, !self.custom_scan_busy).clicked() {
                    let target = self.custom_scan_path.clone();
                    self.start_custom_scan(ctx, target);
                }
            });
        });

        ui.add_space(14.0);

        // Full Scan Threats List
        let visible_full_threats: Vec<ScanReport> = full_scan
            .threats
            .iter()
            .filter(|r| !self.whitelisted_hashes.contains(&r.sha256.to_lowercase()))
            .cloned()
            .collect();
        if !visible_full_threats.is_empty() {
            card_frame(ui, |ui| {
                let unquarantined_malicious: Vec<ScanReport> = visible_full_threats
                    .iter()
                    .filter(|r| {
                        matches!(r.verdict, ThreatLevel::Malicious)
                            && !self.quarantined_paths.contains(&r.file_path)
                    })
                    .cloned()
                    .collect();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Sistem Taraması Tehditleri ({})",
                            visible_full_threats.len()
                        ))
                        .size(15.5)
                        .strong()
                        .color(ACCENT_RED),
                    );
                    if unquarantined_malicious.len() >= 2 {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if accent_button(
                                ui,
                                "🔒 Tüm Zararlıları Karantinaya Al",
                                ACCENT_RED,
                                true,
                            )
                            .clicked()
                            {
                                self.quarantine_all_malicious(&unquarantined_malicious);
                            }
                        });
                    }
                });
                ui.add_space(8.0);
                let mut vt_lookup_hash: Option<String> = None;
                for rep in visible_full_threats {
                    let already_q = self.quarantined_paths.contains(&rep.file_path);
                    let sha_lower = rep.sha256.to_ascii_lowercase();
                    let vt_rep = self.vt_cache.get(&sha_lower);
                    let vt_busy = self.vt_pending.contains(&sha_lower);
                    match render_scan_report_row(ui, &rep, already_q, vt_rep, vt_busy) {
                        ReportRowAction::Quarantine => self.quarantine_report(&rep),
                        ReportRowAction::Whitelist => self.whitelist_report(&rep),
                        ReportRowAction::VirusTotal => {
                            vt_lookup_hash = Some(rep.sha256.clone());
                        }
                        ReportRowAction::None => {}
                    }
                    ui.add_space(6.0);
                }
                if let Some(hash) = vt_lookup_hash {
                    self.start_vt_lookup(ctx, hash);
                }
            });
            ui.add_space(14.0);
        }

        // Custom Scan Results List
        if !self.custom_scan_results.is_empty() {
            card_frame(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Özel Tarama Sonuçları ({})",
                            self.custom_scan_results.len()
                        ))
                        .size(15.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Temizle").clicked() {
                            self.custom_scan_results.clear();
                        }
                    });
                });
                ui.add_space(8.0);
                let mut to_quarantine: Option<ScanReport> = None;
                let mut to_whitelist: Option<ScanReport> = None;
                let mut to_vt_lookup: Option<String> = None;
                // Show threats first, then clean files (cap display to 100 for ultra-fast UI)
                let mut sorted: Vec<ScanReport> = self
                    .custom_scan_results
                    .iter()
                    .filter(|r| !self.whitelisted_hashes.contains(&r.sha256.to_lowercase()))
                    .cloned()
                    .collect();
                sorted.sort_by_key(|r| match r.verdict {
                    ThreatLevel::Malicious => 0,
                    ThreatLevel::Suspicious => 1,
                    ThreatLevel::Clean => 2,
                });
                for rep in sorted.iter().take(100) {
                    let already_q = self.quarantined_paths.contains(&rep.file_path);
                    let sha_lower = rep.sha256.to_ascii_lowercase();
                    let vt_rep = self.vt_cache.get(&sha_lower);
                    let vt_busy = self.vt_pending.contains(&sha_lower);
                    match render_scan_report_row(ui, rep, already_q, vt_rep, vt_busy) {
                        ReportRowAction::Quarantine => to_quarantine = Some(rep.clone()),
                        ReportRowAction::Whitelist => to_whitelist = Some(rep.clone()),
                        ReportRowAction::VirusTotal => to_vt_lookup = Some(rep.sha256.clone()),
                        ReportRowAction::None => {}
                    }
                    ui.add_space(6.0);
                }
                if let Some(rep) = to_quarantine {
                    self.quarantine_report(&rep);
                }
                if let Some(rep) = to_whitelist {
                    self.whitelist_report(&rep);
                }
                if let Some(hash) = to_vt_lookup {
                    self.start_vt_lookup(ctx, hash);
                }
            });
        }
    }

    fn render_process_startup_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.proc_loaded_once && !self.proc_busy {
            self.refresh_process_audit(ctx);
        }

        page_header(
            ui,
            "Süreç & Başlangıç Denetçisi",
            "Çalışan Windows süreçlerini, dijital imza (Authenticode) durumlarını ve otomatik başlangıç girdilerini canlı denetleyin",
        );

        let total_procs = self.proc_list.len();
        let unsigned_procs = self
            .proc_list
            .iter()
            .filter(|p| p.signed == Some(false))
            .count();
        let total_startups = self.startup_list.len();

        ui.columns(3, |cols| {
            stat_card(
                &mut cols[0],
                "Çalışan Süreç",
                &format_num(total_procs as u64),
                "Erişilebilir aktif Windows süreçleri",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[1],
                "İmzasız Süreç",
                &format_num(unsigned_procs as u64),
                "Authenticode imzası doğrulanamayanlar",
                if unsigned_procs > 0 {
                    ACCENT_AMBER
                } else {
                    ACCENT_GREEN
                },
            );
            stat_card(
                &mut cols[2],
                "Başlangıç Girdisi",
                &format_num(total_startups as u64),
                "HKCU / HKLM Run ve Başlangıç Klasörü",
                ACCENT_BLUE,
            );
        });

        ui.add_space(12.0);

        // Toolbar card: Search + Unsigned Only + Refresh
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.proc_filter)
                        .hint_text("Süreç adı, PID, yol veya başlangıç girdisi ara...")
                        .desired_width(300.0),
                );
                ui.add_space(10.0);
                ui.checkbox(&mut self.proc_unsigned_only, "Sadece İmzasızlar");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.proc_busy {
                        "⏳ Yenileniyor..."
                    } else {
                        "🔄 Yenile"
                    };
                    if accent_button(ui, lbl, ACCENT_BLUE, !self.proc_busy).clicked() {
                        self.refresh_process_audit(ctx);
                    }
                    let mem_lbl = if self.mem_scan_busy {
                        "⏳ RAM Taranıyor..."
                    } else {
                        "🧠 RAM Taraması"
                    };
                    if accent_button(ui, mem_lbl, ACCENT_CYAN, !self.mem_scan_busy).clicked() {
                        self.active_tab = Tab::Scan;
                        self.start_memory_scan(ctx);
                    }
                });
            });
        });

        ui.add_space(12.0);

        // Confirmation banner for process termination
        let mut confirmed_kill: Option<(u32, String)> = None;
        let mut cancel_kill = false;
        if let Some((pid, ref name)) = self.proc_confirm_kill {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(64, 22, 26))
                .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                .rounding(egui::Rounding::same(8.0))
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            ACCENT_RED,
                            egui::RichText::new(format!(
                                "⚠  PID {} ({}) sürecini sonlandırmak istediğinize emin misiniz?",
                                pid, name
                            ))
                            .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("İptal").clicked() {
                                cancel_kill = true;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("✓ Evet, Sonlandır")
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    )
                                    .fill(egui::Color32::from_rgb(150, 32, 36)),
                                )
                                .clicked()
                            {
                                confirmed_kill = Some((pid, name.clone()));
                            }
                        });
                    });
                });
            ui.add_space(10.0);
        }

        if cancel_kill {
            self.proc_confirm_kill = None;
        }
        if let Some((pid, name)) = confirmed_kill {
            self.proc_confirm_kill = None;
            match terminate_process(pid) {
                Ok(()) => {
                    self.set_toast(
                        format!("Süreç sonlandırıldı: {} (PID {})", name, pid),
                        ToastKind::Success,
                    );
                    self.refresh_process_audit(ctx);
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }

        let filter = self.proc_filter.trim().to_lowercase();
        let mut scan_request: Option<String> = None;
        let mut kill_request: Option<(u32, String)> = None;
        let self_pid = std::process::id();

        // Running Processes Table
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Çalışan Süreçler")
                        .size(15.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if self.proc_busy && self.proc_list.is_empty() {
                    ui.colored_label(ACCENT_CYAN, "  Süreçler ve dijital imzalar taranıyor...");
                }
            });
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("proc_table_scroll")
                .max_height(340.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("proc_audit_grid")
                        .striped(true)
                        .num_columns(5)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("PID");
                            ui.strong("Uygulama");
                            ui.strong("RAM (MB)");
                            ui.strong("İmza Durumu");
                            ui.strong("İşlemler");
                            ui.end_row();

                            let mut shown = 0usize;
                            for proc in &self.proc_list {
                                if self.proc_unsigned_only && proc.signed != Some(false) {
                                    continue;
                                }
                                if !filter.is_empty()
                                    && !proc.name.to_lowercase().contains(&filter)
                                    && !proc.path.to_lowercase().contains(&filter)
                                    && !proc.pid.to_string().contains(&filter)
                                {
                                    continue;
                                }
                                shown += 1;

                                ui.label(
                                    egui::RichText::new(proc.pid.to_string()).color(TEXT_MUTED),
                                );
                                ui.label(
                                    egui::RichText::new(&proc.name)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                )
                                .on_hover_text(&proc.path);

                                let mem_col = if proc.memory_mb >= 500.0 {
                                    ACCENT_AMBER
                                } else {
                                    ACCENT_CYAN
                                };
                                ui.colored_label(mem_col, format!("{:.1} MB", proc.memory_mb));

                                match proc.signed {
                                    Some(true) => {
                                        ui.colored_label(ACCENT_GREEN, "✓ İmzalı");
                                    }
                                    Some(false) => {
                                        ui.colored_label(ACCENT_AMBER, "⚠ İmzasız");
                                    }
                                    None => {
                                        ui.colored_label(TEXT_MUTED, "— Bilinmiyor");
                                    }
                                }

                                ui.horizontal(|ui| {
                                    let can_scan = !proc.path.is_empty()
                                        && std::path::Path::new(&proc.path).exists();
                                    if ui
                                        .add_enabled(
                                            can_scan && !self.custom_scan_busy,
                                            egui::Button::new("🔍 Tara")
                                                .fill(egui::Color32::from_rgb(24, 58, 92)),
                                        )
                                        .on_hover_text(format!("Dosyayı tara: {}", proc.path))
                                        .clicked()
                                    {
                                        scan_request = Some(proc.path.clone());
                                    }

                                    let can_kill =
                                        proc.pid != 0 && proc.pid != 4 && proc.pid != self_pid;
                                    if ui
                                        .add_enabled(
                                            can_kill,
                                            egui::Button::new("Sonlandır")
                                                .fill(egui::Color32::from_rgb(110, 30, 34)),
                                        )
                                        .on_hover_text(if can_kill {
                                            "Süreci sonlandır"
                                        } else {
                                            "Korumalı süreç sonlandırılamaz"
                                        })
                                        .clicked()
                                    {
                                        kill_request = Some((proc.pid, proc.name.clone()));
                                    }
                                });
                                ui.end_row();
                            }

                            if shown == 0 && !self.proc_busy {
                                ui.label("");
                                ui.colored_label(
                                    TEXT_MUTED,
                                    "Filtreyle eşleşen çalışan süreç bulunamadı.",
                                );
                                ui.label("");
                                ui.label("");
                                ui.label("");
                                ui.end_row();
                            }
                        });
                });
        });

        ui.add_space(14.0);

        // Startup / Persistence Items Table
        let mut disable_request: Option<StartupEntry> = None;

        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Başlangıç / Kalıcılık (Startup & Persistence) Girdileri")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.label(
                egui::RichText::new(
                    "Windows oturum açılışında otomatik çalışan kayıt defteri (Run) ve Başlangıç klasörü girdileri",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("startup_table_scroll")
                .max_height(260.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("startup_audit_grid")
                        .striped(true)
                        .num_columns(4)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Kaynak");
                            ui.strong("Ad");
                            ui.strong("Komut / Yol");
                            ui.strong("İşlemler");
                            ui.end_row();

                            let mut shown = 0usize;
                            for entry in &self.startup_list {
                                if !filter.is_empty()
                                    && !entry.source.to_lowercase().contains(&filter)
                                    && !entry.name.to_lowercase().contains(&filter)
                                    && !entry.command.to_lowercase().contains(&filter)
                                    && !entry.exe_path.to_lowercase().contains(&filter)
                                {
                                    continue;
                                }
                                shown += 1;

                                let src_col = if entry.source.starts_with("HKLM") {
                                    ACCENT_AMBER
                                } else if entry.source.starts_with("HKCU") {
                                    ACCENT_CYAN
                                } else {
                                    ACCENT_BLUE
                                };
                                ui.colored_label(src_col, &entry.source);
                                ui.label(
                                    egui::RichText::new(&entry.name)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.label(
                                    egui::RichText::new(truncate_path(&entry.command, 72))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                )
                                .on_hover_text(&entry.command);

                                ui.horizontal(|ui| {
                                    let can_scan = !entry.exe_path.is_empty()
                                        && std::path::Path::new(&entry.exe_path).exists();
                                    if ui
                                        .add_enabled(
                                            can_scan && !self.custom_scan_busy,
                                            egui::Button::new("🔍 Tara")
                                                .fill(egui::Color32::from_rgb(24, 58, 92)),
                                        )
                                        .on_hover_text(format!("Dosyayı tara: {}", entry.exe_path))
                                        .clicked()
                                    {
                                        scan_request = Some(entry.exe_path.clone());
                                    }

                                    if ui
                                        .add_enabled(
                                            entry.can_disable,
                                            egui::Button::new("Devre Dışı Bırak")
                                                .fill(egui::Color32::from_rgb(110, 30, 34)),
                                        )
                                        .on_hover_text("Başlangıç girdisini kaldır")
                                        .clicked()
                                    {
                                        disable_request = Some(entry.clone());
                                    }
                                });
                                ui.end_row();
                            }

                            if shown == 0 && !self.proc_busy {
                                ui.label("");
                                ui.colored_label(
                                    TEXT_MUTED,
                                    "Başlangıç girdisi bulunamadı.",
                                );
                                ui.label("");
                                ui.label("");
                                ui.end_row();
                            }
                        });
                });
        });

        ui.add_space(14.0);

        // Scheduled Tasks Persistence Auditor Card
        let suspicious_task_count = self
            .scheduled_tasks
            .iter()
            .filter(|t| t.suspicious)
            .count();
        let total_tasks = self.scheduled_tasks.len();
        let mut disable_task_request: Option<String> = None;

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Zamanlanmış Görevler (Kalıcılık Denetimi)")
                        .size(15.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(8.0);
                let (badge_bg, badge_fg, badge_txt) = if suspicious_task_count > 0 {
                    (
                        egui::Color32::from_rgb(76, 22, 26),
                        ACCENT_RED,
                        format!("⚠ {} Şüpheli / {} Görev", suspicious_task_count, total_tasks),
                    )
                } else {
                    (
                        egui::Color32::from_rgb(16, 56, 42),
                        ACCENT_GREEN,
                        format!("✓ 0 Şüpheli / {} Görev", total_tasks),
                    )
                };
                egui::Frame::none()
                    .fill(badge_bg)
                    .rounding(egui::Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(badge_txt)
                                .size(11.5)
                                .strong()
                                .color(badge_fg),
                        );
                    });
            });
            ui.label(
                egui::RichText::new(
                    "Üçüncü parti zamanlanmış görevler ve şüpheli kalıcılık (PowerShell/LOLBin/Temp) saptamaları",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("schtasks_table_scroll")
                .max_height(300.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("schtasks_audit_grid")
                        .striped(true)
                        .num_columns(5)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Görev Adı");
                            ui.strong("Durum");
                            ui.strong("Komut");
                            ui.strong("Risk Rozeti");
                            ui.strong("İşlemler");
                            ui.end_row();

                            let mut shown = 0usize;
                            for task in &self.scheduled_tasks {
                                if !filter.is_empty()
                                    && !task.task_name.to_lowercase().contains(&filter)
                                    && !task.status.to_lowercase().contains(&filter)
                                    && !task.command.to_lowercase().contains(&filter)
                                    && !task
                                        .reason
                                        .as_deref()
                                        .unwrap_or("")
                                        .to_lowercase()
                                        .contains(&filter)
                                {
                                    continue;
                                }
                                shown += 1;

                                ui.label(
                                    egui::RichText::new(truncate_path(&task.task_name, 38))
                                        .strong()
                                        .color(if task.suspicious {
                                            ACCENT_RED
                                        } else {
                                            TEXT_PRIMARY
                                        }),
                                )
                                .on_hover_text(&task.task_name);

                                let status_lower = task.status.to_lowercase();
                                let status_col = if status_lower.contains("disabled")
                                    || status_lower.contains("devre dışı")
                                {
                                    TEXT_MUTED
                                } else if status_lower.contains("running")
                                    || status_lower.contains("çalışıyor")
                                {
                                    ACCENT_CYAN
                                } else {
                                    ACCENT_GREEN
                                };
                                ui.colored_label(status_col, &task.status);

                                ui.label(
                                    egui::RichText::new(truncate_path(&task.command, 56))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                )
                                .on_hover_text(&task.command);

                                if task.suspicious {
                                    let reason_str = task
                                        .reason
                                        .as_deref()
                                        .unwrap_or("Şüpheli kalıcılık göstergesi");
                                    egui::Frame::none()
                                        .fill(egui::Color32::from_rgb(76, 22, 26))
                                        .rounding(egui::Rounding::same(5.0))
                                        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new("⚠ Şüpheli")
                                                    .size(11.5)
                                                    .strong()
                                                    .color(ACCENT_RED),
                                            )
                                            .on_hover_text(reason_str);
                                        });
                                } else {
                                    egui::Frame::none()
                                        .fill(egui::Color32::from_rgb(16, 56, 42))
                                        .rounding(egui::Rounding::same(5.0))
                                        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new("✓ Normal")
                                                    .size(11.5)
                                                    .color(ACCENT_GREEN),
                                            );
                                        });
                                }

                                let already_disabled = status_lower.contains("disabled")
                                    || status_lower.contains("devre dışı");
                                if ui
                                    .add_enabled(
                                        !already_disabled,
                                        egui::Button::new("Devre Dışı Bırak")
                                            .fill(egui::Color32::from_rgb(110, 30, 34)),
                                    )
                                    .on_hover_text(if already_disabled {
                                        "Görev zaten devre dışı"
                                    } else {
                                        "Zamanlanmış görevi devre dışı bırak"
                                    })
                                    .clicked()
                                {
                                    disable_task_request = Some(task.task_name.clone());
                                }
                                ui.end_row();
                            }

                            if shown == 0 && !self.proc_busy {
                                ui.label("");
                                ui.colored_label(
                                    TEXT_MUTED,
                                    "Zamanlanmış görev bulunamadı.",
                                );
                                ui.label("");
                                ui.label("");
                                ui.label("");
                                ui.end_row();
                            }
                        });
                });
        });

        if let Some((pid, name)) = kill_request {
            self.proc_confirm_kill = Some((pid, name));
        }

        if let Some(entry) = disable_request {
            match disable_startup_item(&entry) {
                Ok(()) => {
                    self.set_toast(
                        format!("Başlangıç girdisi devre dışı bırakıldı: {}", entry.name),
                        ToastKind::Success,
                    );
                    self.refresh_process_audit(ctx);
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }

        if let Some(task_name) = disable_task_request {
            match disable_scheduled_task(&task_name) {
                Ok(()) => {
                    self.set_toast(
                        format!("Zamanlanmış görev devre dışı bırakıldı: {}", task_name),
                        ToastKind::Success,
                    );
                    self.refresh_process_audit(ctx);
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }

        if let Some(target_path) = scan_request {
            self.custom_scan_path = target_path.clone();
            self.active_tab = Tab::Scan;
            self.start_custom_scan(ctx, target_path);
        }
    }

    fn render_firewall_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        page_header(
            ui,
            "Güvenlik Duvarı",
            "Windows Defender Firewall kurallarını yönetin ve canlı TCP/UDP bağlantılarını izleyin",
        );

        if !self.is_admin {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(56, 38, 14))
                .stroke(egui::Stroke::new(1.0_f32, ACCENT_AMBER))
                .rounding(egui::Rounding::same(8.0))
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.colored_label(
                        ACCENT_AMBER,
                        egui::RichText::new(
                            "⚠ Yönetici Yetkisi Gerekli: Güvenlik duvarı kuralı eklemek veya kaldırmak için AegisAV'yi 'Yönetici olarak çalıştır' ile açmalısınız. Canlı bağlantıları salt-okunur izleyebilirsiniz.",
                        )
                        .strong(),
                    );
                });
            ui.add_space(12.0);
        }

        // Live Connection Summary Metrics (4-card row)
        let established_count = self
            .fw_overview
            .connections
            .iter()
            .filter(|c| c.state == "ESTABLISHED")
            .count();
        let listening_count = self
            .fw_overview
            .connections
            .iter()
            .filter(|c| c.state == "LISTENING")
            .count();
        let suspicious_count = self
            .fw_overview
            .connections
            .iter()
            .filter(|c| c.is_suspicious)
            .count();
        let active_rules_count = self.fw_overview.rules.len();

        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "Aktif Bağlantı (ESTABLISHED)",
                &established_count.to_string(),
                "Canlı kurulu TCP bağlantısı",
                ACCENT_BLUE,
            );
            stat_card(
                &mut cols[1],
                "Dinlenen Port (LISTENING)",
                &listening_count.to_string(),
                "Açık dinleme soketi",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[2],
                "Şüpheli Bağlantı",
                &suspicious_count.to_string(),
                if suspicious_count > 0 {
                    "C2 / şüpheli port tespit edildi"
                } else {
                    "Şüpheli trafik algılanmadı"
                },
                if suspicious_count > 0 {
                    ACCENT_RED
                } else {
                    ACCENT_GREEN
                },
            );
            stat_card(
                &mut cols[3],
                "Aktif Engel Kuralı",
                &active_rules_count.to_string(),
                "AegisAV güvenlik duvarı kuralı",
                ACCENT_AMBER,
            );
        });

        ui.add_space(12.0);

        // C2 Threat Intelligence Bar (Abuse.ch Feodo Tracker)
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "🛡 C2 Tehdit IP Listesi: {} IP",
                        self.fw_overview.c2_ip_count
                    ))
                    .size(14.5)
                    .strong()
                    .color(if self.fw_overview.c2_ip_count > 0 {
                        ACCENT_CYAN
                    } else {
                        TEXT_MUTED
                    }),
                );
                if suspicious_count > 0 {
                    ui.add_space(10.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(95, 24, 28))
                        .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "⚠ {} Şüpheli Bağlantı",
                                    suspicious_count
                                ))
                                .size(12.5)
                                .strong()
                                .color(egui::Color32::from_rgb(255, 190, 190)),
                            );
                        });
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.c2_updating {
                        "⏳ Güncelleniyor..."
                    } else {
                        "🌐 C2 IP Listesini Güncelle (Feodo)"
                    };
                    if accent_button(ui, lbl, ACCENT_CYAN, !self.c2_updating).clicked() {
                        self.update_c2_blocklist(ctx);
                    }
                    if suspicious_count > 0 {
                        if accent_button(
                            ui,
                            "⚠ Tüm Şüpheli IP'leri Engelle",
                            ACCENT_RED,
                            !self.fw_busy,
                        )
                        .clicked()
                        {
                            self.block_all_suspicious_ips(ctx);
                        }
                    }
                });
            });
        });

        ui.add_space(12.0);

        // Add Rule Form
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Yeni Engelleme Kuralı Ekle")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label("Tür:");
                egui::ComboBox::from_id_salt("fw_type_combo")
                    .selected_text(match self.fw_target_type.as_str() {
                        "app" => "Uygulama (.exe)",
                        "ip" => "IP Adresi",
                        "port" => "TCP Port",
                        _ => "Uygulama (.exe)",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.fw_target_type,
                            "app".to_string(),
                            "Uygulama (.exe)",
                        );
                        ui.selectable_value(
                            &mut self.fw_target_type,
                            "ip".to_string(),
                            "IP Adresi",
                        );
                        ui.selectable_value(
                            &mut self.fw_target_type,
                            "port".to_string(),
                            "TCP Port",
                        );
                    });

                ui.label("Yön:");
                egui::ComboBox::from_id_salt("fw_dir_combo")
                    .selected_text(match self.fw_direction.as_str() {
                        "in" => "Gelen (Inbound)",
                        "out" => "Giden (Outbound)",
                        _ => "Gelen + Giden",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.fw_direction,
                            "both".to_string(),
                            "Gelen + Giden",
                        );
                        ui.selectable_value(
                            &mut self.fw_direction,
                            "out".to_string(),
                            "Giden (Outbound)",
                        );
                        ui.selectable_value(
                            &mut self.fw_direction,
                            "in".to_string(),
                            "Gelen (Inbound)",
                        );
                    });
            });

            ui.add_space(8.0);
            let hint = match self.fw_target_type.as_str() {
                "app" => r"Örn: C:\Program Files\...\uygulama.exe",
                "ip" => "Örn: 185.220.101.1",
                _ => "Örn: 4444",
            };

            ui.horizontal(|ui| {
                let extra = if self.fw_target_type == "app" {
                    270.0
                } else {
                    160.0
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.fw_target_input)
                        .hint_text(hint)
                        .desired_width((ui.available_width() - extra).max(200.0)),
                );
                if self.fw_target_type == "app" && ui.button("📄 .exe Seç...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Uygulamalar", &["exe"])
                        .pick_file()
                    {
                        self.fw_target_input = p.to_string_lossy().to_string();
                    }
                }
                if accent_button(ui, "🚫 Kural Ekle", ACCENT_RED, !self.fw_busy).clicked() {
                    let tt = self.fw_target_type.clone();
                    let tgt = self.fw_target_input.clone();
                    let dir = self.fw_direction.clone();
                    self.add_firewall_rule(ctx, tt, tgt, dir);
                }
            });
        });

        ui.add_space(14.0);

        // Active AegisAV Rules Table
        card_frame(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Aktif AegisAV Kuralları ({})",
                        self.fw_overview.rules.len()
                    ))
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.fw_busy, egui::Button::new("📥 Kuralları İçe Aktar"))
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("JSON Kural Dosyası", &["json"])
                            .pick_file()
                        {
                            self.import_firewall_rules(ctx, path);
                        }
                    }
                    if ui
                        .button("📤 Kuralları Dışa Aktar (JSON)")
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("aegisav_firewall_rules.json")
                            .add_filter("JSON Kural Dosyası", &["json"])
                            .save_file()
                        {
                            self.export_firewall_rules(ctx, path);
                        }
                    }
                });
            });
            ui.add_space(8.0);

            if self.fw_overview.rules.is_empty() {
                ui.label(
                    egui::RichText::new("Henüz eklenmiş bir AegisAV güvenlik duvarı kuralı yok.")
                        .color(TEXT_MUTED),
                );
            } else {
                let mut remove_id: Option<String> = None;
                egui::Grid::new("fw_rules_grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        ui.strong("Kural Adı");
                        ui.strong("Tür");
                        ui.strong("Hedef");
                        ui.strong("Yön");
                        ui.strong("İşlem");
                        ui.end_row();

                        for rule in &self.fw_overview.rules {
                            ui.label(&rule.rule_name);
                            ui.colored_label(ACCENT_CYAN, rule.target_type.to_uppercase());
                            ui.label(truncate_path(&rule.target, 55));
                            ui.label(&rule.direction);
                            if ui
                                .add_enabled(
                                    !self.fw_busy,
                                    egui::Button::new("Kaldır").fill(egui::Color32::from_rgb(
                                        90, 28, 32,
                                    )),
                                )
                                .clicked()
                            {
                                remove_id = Some(rule.id.clone());
                            }
                            ui.end_row();
                        }
                    });
                if let Some(id) = remove_id {
                    self.remove_firewall_rule(ctx, id);
                }
            }
        });

        ui.add_space(14.0);

        // Live TCP/UDP Connections Table
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Canlı TCP/UDP Bağlantıları ({})",
                        self.fw_overview.connections.len()
                    ))
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.fw_busy {
                        "⏳ Yenileniyor..."
                    } else {
                        "🔄 Yenile"
                    };
                    if accent_button(ui, lbl, ACCENT_BLUE, !self.fw_busy).clicked() {
                        self.refresh_firewall(ctx);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.fw_conn_filter)
                            .hint_text("Süreç veya IP filtrele...")
                            .desired_width(200.0),
                    );
                });
            });
            ui.add_space(8.0);

            let filter = self.fw_conn_filter.to_lowercase();
            let mut block_req: Option<(String, String)> = None;

            egui::Grid::new("fw_conns_grid")
                .striped(true)
                .num_columns(7)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Prot.");
                    ui.strong("Süreç");
                    ui.strong("PID");
                    ui.strong("Yerel Adres");
                    ui.strong("Uzak Adres");
                    ui.strong("Durum");
                    ui.strong("İşlem");
                    ui.end_row();

                    for conn in &self.fw_overview.connections {
                        if !filter.is_empty()
                            && !conn.process_name.to_lowercase().contains(&filter)
                            && !conn.remote_addr.to_lowercase().contains(&filter)
                            && !conn.local_addr.to_lowercase().contains(&filter)
                        {
                            continue;
                        }
                        ui.colored_label(
                            if conn.is_suspicious {
                                ACCENT_RED
                            } else {
                                ACCENT_CYAN
                            },
                            &conn.protocol,
                        );
                        if conn.is_suspicious {
                            ui.label(
                                egui::RichText::new(format!("⚠ {}", conn.process_name))
                                    .strong()
                                    .color(ACCENT_RED),
                            );
                        } else {
                            ui.label(&conn.process_name);
                        }
                        ui.label(conn.pid.to_string());
                        ui.label(&conn.local_addr);
                        if conn.is_suspicious {
                            ui.label(
                                egui::RichText::new(&conn.remote_addr)
                                    .strong()
                                    .color(ACCENT_AMBER),
                            );
                        } else {
                            ui.label(&conn.remote_addr);
                        }
                        if conn.is_suspicious {
                            let tag = conn
                                .threat_tag
                                .as_deref()
                                .unwrap_or("Şüpheli Bağlantı");
                            let is_c2 = tag.contains("C2");
                            let (bg, border, fg) = if is_c2 {
                                (
                                    egui::Color32::from_rgb(105, 22, 26),
                                    ACCENT_RED,
                                    egui::Color32::from_rgb(255, 200, 200),
                                )
                            } else {
                                (
                                    egui::Color32::from_rgb(92, 54, 14),
                                    ACCENT_AMBER,
                                    egui::Color32::from_rgb(255, 226, 175),
                                )
                            };
                            ui.vertical(|ui| {
                                ui.colored_label(ACCENT_RED, egui::RichText::new(&conn.state).strong());
                                egui::Frame::none()
                                    .fill(bg)
                                    .stroke(egui::Stroke::new(1.0_f32, border))
                                    .rounding(egui::Rounding::same(5.0))
                                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(format!("⚠ {}", tag))
                                                .size(11.5)
                                                .strong()
                                                .color(fg),
                                        );
                                    });
                            });
                        } else {
                            let st_col = match conn.state.as_str() {
                                "ESTABLISHED" => ACCENT_GREEN,
                                "LISTENING" => ACCENT_BLUE,
                                _ => TEXT_MUTED,
                            };
                            ui.colored_label(st_col, &conn.state);
                        }

                        let can_block = !conn.process_path.is_empty()
                            && conn.process_path != "NTOSKRNL"
                            && std::path::Path::new(&conn.process_path).exists();
                        let remote_ip = extract_ip(&conn.remote_addr);
                        let has_remote_ip = remote_ip.is_some();

                        ui.horizontal(|ui| {
                            if can_block {
                                if ui
                                    .add_enabled(
                                        !self.fw_busy,
                                        egui::Button::new("Ağdan Kes")
                                            .fill(egui::Color32::from_rgb(110, 30, 34)),
                                    )
                                    .on_hover_text(format!(
                                        "Uygulamayı engelle: {}",
                                        conn.process_path
                                    ))
                                    .clicked()
                                {
                                    block_req = Some(("app".to_string(), conn.process_path.clone()));
                                }
                            }
                            if let Some(ip) = remote_ip {
                                if ui
                                    .add_enabled(
                                        !self.fw_busy,
                                        egui::Button::new("IP Engelle")
                                            .fill(egui::Color32::from_rgb(140, 62, 18)),
                                    )
                                    .on_hover_text(format!("Uzak IP'yi engelle: {}", ip))
                                    .clicked()
                                {
                                    block_req = Some(("ip".to_string(), ip));
                                }
                            }
                            if !can_block && !has_remote_ip {
                                ui.label(egui::RichText::new("—").color(TEXT_MUTED));
                            }
                        });
                        ui.end_row();
                    }
                });

            if let Some((tt, tgt)) = block_req {
                self.add_firewall_rule(ctx, tt, tgt, "both".to_string());
            }
        });

        ui.add_space(14.0);

        // DNS Cache Inspector Card
        let dns_suspicious_count = self
            .dns_cache_entries
            .iter()
            .filter(|e| e.suspicious)
            .count();
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "🌐 DNS Önbellek Denetçisi ({})",
                        self.dns_cache_entries.len()
                    ))
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                if dns_suspicious_count > 0 {
                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(95, 24, 28))
                        .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "⚠ {} Şüpheli Kayıt",
                                    dns_suspicious_count
                                ))
                                .size(12.0)
                                .strong()
                                .color(egui::Color32::from_rgb(255, 190, 190)),
                            );
                        });
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if accent_button(
                        ui,
                        "🧹 DNS Temizle (Flush)",
                        ACCENT_AMBER,
                        !self.dns_cache_busy,
                    )
                    .clicked()
                    {
                        self.flush_dns_cache_async(ctx);
                    }
                    ui.add_space(6.0);
                    let scan_lbl = if self.dns_cache_busy {
                        "⏳ Taranıyor..."
                    } else {
                        "🔍 DNS Önbelleğini Tara"
                    };
                    if accent_button(ui, scan_lbl, ACCENT_CYAN, !self.dns_cache_busy).clicked() {
                        self.scan_dns_cache(ctx);
                    }
                });
            });
            ui.add_space(8.0);

            if self.dns_cache_entries.is_empty() {
                let msg = if !self.dns_cache_scanned_once {
                    "Windows DNS çözümleyici önbelleğini Feodo C2 IP'leri ve DGA benzeri şüpheli alan adlarına karşı denetlemek için 'DNS Önbelleğini Tara' butonuna tıklayın."
                } else {
                    "DNS önbelleğinde çözümlenmiş IPv4 kaydı bulunamadı."
                };
                ui.label(egui::RichText::new(msg).color(TEXT_MUTED));
            } else {
                let mut dns_block_ip: Option<String> = None;
                egui::ScrollArea::vertical()
                    .id_salt("fw_dns_cache_scroll")
                    .max_height(260.0)
                    .show(ui, |ui| {
                        egui::Grid::new("fw_dns_cache_grid")
                            .striped(true)
                            .num_columns(4)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong("Alan Adı (Domain)");
                                ui.strong("IP Adresi");
                                ui.strong("Risk Rozeti");
                                ui.strong("İşlem");
                                ui.end_row();

                                for entry in &self.dns_cache_entries {
                                    if entry.suspicious {
                                        ui.label(
                                            egui::RichText::new(format!("⚠ {}", entry.domain))
                                                .strong()
                                                .color(ACCENT_RED),
                                        );
                                        ui.label(
                                            egui::RichText::new(&entry.ip)
                                                .strong()
                                                .color(ACCENT_AMBER),
                                        );
                                        let reason = entry
                                            .reason
                                            .as_deref()
                                            .unwrap_or("Şüpheli DNS Kaydı");
                                        let is_c2 = reason.contains("C2");
                                        let (bg, border, fg) = if is_c2 {
                                            (
                                                egui::Color32::from_rgb(105, 22, 26),
                                                ACCENT_RED,
                                                egui::Color32::from_rgb(255, 200, 200),
                                            )
                                        } else {
                                            (
                                                egui::Color32::from_rgb(92, 54, 14),
                                                ACCENT_AMBER,
                                                egui::Color32::from_rgb(255, 226, 175),
                                            )
                                        };
                                        egui::Frame::none()
                                            .fill(bg)
                                            .stroke(egui::Stroke::new(1.0_f32, border))
                                            .rounding(egui::Rounding::same(5.0))
                                            .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    egui::RichText::new(format!("⚠ {}", reason))
                                                        .size(11.5)
                                                        .strong()
                                                        .color(fg),
                                                );
                                            });
                                        if ui
                                            .add_enabled(
                                                !self.fw_busy,
                                                egui::Button::new("IP Engelle").fill(
                                                    egui::Color32::from_rgb(140, 62, 18),
                                                ),
                                            )
                                            .on_hover_text(format!(
                                                "Şüpheli IP'yi engelle: {}",
                                                entry.ip
                                            ))
                                            .clicked()
                                        {
                                            dns_block_ip = Some(entry.ip.clone());
                                        }
                                    } else {
                                        ui.label(&entry.domain);
                                        ui.label(&entry.ip);
                                        ui.colored_label(ACCENT_GREEN, "✓ Temiz");
                                        ui.label(egui::RichText::new("—").color(TEXT_MUTED));
                                    }
                                    ui.end_row();
                                }
                            });
                    });

                if let Some(ip) = dns_block_ip {
                    self.add_firewall_rule(ctx, "ip".to_string(), ip, "both".to_string());
                }
            }
        });
    }

    fn render_sandbox_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        page_header(
            ui,
            "İzole Sandbox (Windows Home)",
            "Şüpheli dosyaları Low Integrity kısıtlı token + Job Object + izole klasör içinde güvenle analiz edin",
        );

        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Dosya Seç ve İzole Ortamda Çalıştır")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.sandbox_path)
                        .hint_text("Çalıştırılacak .exe, .bat veya .ps1 dosyasını seçin...")
                        .desired_width(ui.available_width() - 130.0),
                );
                if ui.button("📄 Dosya Seç...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Çalıştırılabilir / Betik", &["exe", "bat", "cmd", "ps1"])
                        .pick_file()
                    {
                        self.sandbox_path = p.to_string_lossy().to_string();
                    }
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label("Zaman Aşımı (Süre):");
                ui.add(egui::Slider::new(&mut self.sandbox_timeout, 2..=20).suffix(" sn"));
                ui.add_space(16.0);
                let lbl = if self.sandbox_busy {
                    "⏳ Sandbox Çalışıyor..."
                } else {
                    "▶ Sandbox'ta Çalıştır"
                };
                if accent_button(ui, lbl, ACCENT_BLUE, !self.sandbox_busy).clicked() {
                    self.start_sandbox_run(ctx);
                }
            });
        });

        ui.add_space(14.0);

        if let Some(ref rep) = self.sandbox_report {
            card_frame(ui, |ui| {
                ui.horizontal(|ui| {
                    verdict_badge(ui, &rep.verdict);
                    ui.label(
                        egui::RichText::new(format!(
                            "Sandbox Raporu #{} — Skor: {}/100",
                            rep.run_id, rep.score
                        ))
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "Süre: {} ms{}",
                                rep.duration_ms,
                                if rep.timed_out { " (Zaman Aşımı)" } else { "" }
                            ))
                            .color(ACCENT_CYAN),
                        );
                    });
                });

                ui.add_space(8.0);
                egui::Frame::none()
                    .fill(BG_CARD_ALT)
                    .rounding(egui::Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(format!("İzolasyon Modu: {}", rep.isolation_mode))
                                .color(ACCENT_GREEN)
                                .size(12.5),
                        );
                    });

                ui.add_space(12.0);
                ui.columns(2, |cols| {
                    cols[0].label(
                        egui::RichText::new(format!(
                            "Başlatılan Süreçler ({})",
                            rep.spawned_processes.len()
                        ))
                        .strong()
                        .color(TEXT_PRIMARY),
                    );
                    cols[0].add_space(4.0);
                    if rep.spawned_processes.is_empty() {
                        cols[0].label(egui::RichText::new("Yok").color(TEXT_MUTED));
                    } else {
                        for p in &rep.spawned_processes {
                            cols[0].label(format!("• {} (PID: {})", p.name, p.pid));
                        }
                    }

                    cols[1].label(
                        egui::RichText::new(format!(
                            "Oluşturulan Dosyalar ({})",
                            rep.created_files.len()
                        ))
                        .strong()
                        .color(TEXT_PRIMARY),
                    );
                    cols[1].add_space(4.0);
                    if rep.created_files.is_empty() {
                        cols[1].label(egui::RichText::new("Yok").color(TEXT_MUTED));
                    } else {
                        for f in &rep.created_files {
                            cols[1].colored_label(ACCENT_AMBER, format!("• {}", f));
                        }
                    }
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(format!(
                        "Ağ Bağlantı Denemeleri ({})",
                        rep.network_attempts.len()
                    ))
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                if rep.network_attempts.is_empty() {
                    ui.label(
                        egui::RichText::new("Harici ağ bağlantısı denemesi tespit edilmedi.")
                            .color(TEXT_MUTED),
                    );
                } else {
                    for net in &rep.network_attempts {
                        ui.colored_label(ACCENT_AMBER, format!("• {}", net));
                    }
                }

                if !rep.captured_output.is_empty() {
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("Yakalanan Konsol Çıktısı (stdout / stderr)")
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(4.0);
                    egui::Frame::none()
                        .fill(BG_CARD_ALT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("sandbox_captured_output_scroll")
                                .max_height(160.0)
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(&rep.captured_output)
                                            .monospace()
                                            .size(11.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                });
                        });
                }

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(format!("Davranışsal Bulgular ({})", rep.findings.len()))
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                if rep.findings.is_empty() {
                    ui.colored_label(
                        ACCENT_GREEN,
                        "✓ Şüpheli bir çalışma zamanı davranışı tespit edilmedi.",
                    );
                } else {
                    for f in &rep.findings {
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(ACCENT_RED, format!("[+{}]", f.score));
                            ui.strong(&f.rule_name);
                            ui.label("—");
                            ui.label(&f.description);
                        });
                    }
                }
            });
        }
    }

    fn render_quarantine_tab(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Karantina Kasası",
            "AES-256-GCM ile şifrelenerek etkisiz hale getirilen tehditleri yönetin",
        );

        card_frame(ui, |ui| {
            let mut clear_all_now = false;
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Karantinadaki Dosyalar ({})",
                        self.quarantine_items.len()
                    ))
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new(format!(
                        "Toplam Kasa Boyutu: {}",
                        format_bytes(self.quarantine_vault_size_bytes)
                    ))
                    .size(12.5)
                    .color(ACCENT_CYAN),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("🔄 Yenile").clicked() {
                        self.refresh_quarantine();
                    }
                    if !self.quarantine_items.is_empty() {
                        if self.quarantine_confirm_clear_all {
                            if ui.button("Vazgeç").clicked() {
                                self.quarantine_confirm_clear_all = false;
                            }
                            if ui
                                .add(
                                    egui::Button::new("⚠ Onayla: Tümünü Sil")
                                        .fill(egui::Color32::from_rgb(160, 28, 34)),
                                )
                                .clicked()
                            {
                                clear_all_now = true;
                            }
                        } else if ui
                            .add(
                                egui::Button::new("🗑 Tümünü Kalıcı Sil")
                                    .fill(egui::Color32::from_rgb(110, 30, 34)),
                            )
                            .clicked()
                        {
                            self.quarantine_confirm_clear_all = true;
                        }
                    }
                });
            });

            if clear_all_now {
                self.quarantine_confirm_clear_all = false;
                let res = self
                    .state
                    .vault
                    .lock()
                    .map_err(|_| "Kilit hatası".to_string())
                    .and_then(|v| v.delete_all());
                match res {
                    Ok(count) => {
                        self.refresh_quarantine();
                        self.set_toast(
                            format!("Karantina kasasındaki {} dosya kalıcı olarak silindi.", count),
                            ToastKind::Success,
                        );
                    }
                    Err(e) => self.set_toast(e, ToastKind::Error),
                }
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("🔍 Ara:").size(12.5).color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.quarantine_filter)
                        .hint_text("Dosya adı veya orijinal yola göre filtrele...")
                        .desired_width(340.0),
                );
                if !self.quarantine_filter.is_empty() && ui.button("✕ Temizle").clicked() {
                    self.quarantine_filter.clear();
                }
            });
            ui.add_space(10.0);

            if self.quarantine_items.is_empty() {
                ui.label(
                    egui::RichText::new("Karantina kasası şu an boş. Sisteminiz temiz görünüyor.")
                        .color(TEXT_MUTED),
                );
            } else {
                let query = self.quarantine_filter.trim().to_lowercase();
                let filtered: Vec<&crate::models::QuarantineEntry> = self
                    .quarantine_items
                    .iter()
                    .filter(|item| {
                        if query.is_empty() {
                            true
                        } else {
                            item.file_name.to_lowercase().contains(&query)
                                || item.original_path.to_lowercase().contains(&query)
                        }
                    })
                    .collect();

                if filtered.is_empty() {
                    ui.label(
                        egui::RichText::new("Arama filtresiyle eşleşen karantina kaydı bulunamadı.")
                            .color(TEXT_MUTED),
                    );
                } else {
                    let mut restore_id: Option<String> = None;
                    let mut delete_id: Option<String> = None;

                    for item in filtered {
                        egui::Frame::none()
                            .fill(BG_CARD_ALT)
                            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .rounding(egui::Rounding::same(8.0))
                            .inner_margin(egui::Margin::same(12.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    verdict_badge(ui, &item.threat_level);
                                    ui.label(
                                        egui::RichText::new(&item.file_name)
                                            .strong()
                                            .size(14.0)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "({})",
                                            format_bytes(item.file_size)
                                        ))
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new("🗑 Kalıcı Sil")
                                                        .fill(egui::Color32::from_rgb(110, 30, 34)),
                                                )
                                                .clicked()
                                            {
                                                delete_id = Some(item.id.clone());
                                            }
                                            if ui
                                                .add(
                                                    egui::Button::new("↩ Geri Yükle")
                                                        .fill(egui::Color32::from_rgb(30, 64, 100)),
                                                )
                                                .clicked()
                                            {
                                                restore_id = Some(item.id.clone());
                                            }
                                        },
                                    );
                                });
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Orijinal Yol: {}",
                                        item.original_path
                                    ))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Sebep: {} • SHA-256: {}...",
                                        item.reason,
                                        &item.sha256[..item.sha256.len().min(16)]
                                    ))
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                                );
                            });
                        ui.add_space(8.0);
                    }

                    if let Some(id) = restore_id {
                        let res = self
                            .state
                            .vault
                            .lock()
                            .map_err(|_| "Kilit hatası".to_string())
                            .and_then(|v| v.restore(&id));
                        match res {
                            Ok(p) => {
                                self.refresh_quarantine();
                                self.set_toast(
                                    format!("Dosya geri yüklendi: {}", p),
                                    ToastKind::Success,
                                );
                            }
                            Err(e) => self.set_toast(e, ToastKind::Error),
                        }
                    }
                    if let Some(id) = delete_id {
                        let res = self
                            .state
                            .vault
                            .lock()
                            .map_err(|_| "Kilit hatası".to_string())
                            .and_then(|v| v.delete(&id));
                        match res {
                            Ok(()) => {
                                self.refresh_quarantine();
                                self.set_toast("Dosya kalıcı olarak silindi.", ToastKind::Success);
                            }
                            Err(e) => self.set_toast(e, ToastKind::Error),
                        }
                    }
                }
            }
        });
    }

    fn render_realtime_tab(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Canlı Koruma",
            "İndirilenler, Masaüstü veya özel seçtiğiniz klasörleri gerçek zamanlı izleyin",
        );

        let (running, watched_dirs) = self
            .state
            .watcher
            .lock()
            .map(|w| (w.running, w.watched_dirs.clone()))
            .unwrap_or((false, Vec::new()));

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                let col = if running { ACCENT_GREEN } else { ACCENT_RED };
                ui.colored_label(
                    col,
                    egui::RichText::new(if running {
                        "● Canlı Koruma Aktif"
                    } else {
                        "● Canlı Koruma Durduruldu"
                    })
                    .size(15.5)
                    .strong(),
                );
            });

            if !watched_dirs.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!("İzlenen Klasörler: {}", watched_dirs.join("  |  ")))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            }

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.realtime_dir_input)
                        .hint_text("Boş bırakırsanız İndirilenler + Masaüstü izlenir...")
                        .desired_width(ui.available_width() - 310.0),
                );
                if ui.button("📁 Klasör Seç...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.realtime_dir_input = p.to_string_lossy().to_string();
                    }
                }
                if accent_button(ui, "▶ Başlat", ACCENT_GREEN, true).clicked() {
                    let dirs = if !self.realtime_dir_input.trim().is_empty() {
                        vec![PathBuf::from(self.realtime_dir_input.trim())]
                    } else {
                        let mut d = Vec::new();
                        if let Some(dl) = dirs::download_dir() {
                            d.push(dl);
                        }
                        if let Some(desk) = dirs::desktop_dir() {
                            d.push(desk);
                        }
                        d
                    };
                    let res = self
                        .state
                        .watcher
                        .lock()
                        .map_err(|_| "Kilit hatası".to_string())
                        .and_then(|mut w| {
                            w.start(
                                dirs,
                                self.state.scanner.clone(),
                                self.state.vault.clone(),
                                self.state.events.clone(),
                                self.state.auto_quarantine.clone(),
                                self.state.total_scans.clone(),
                                self.state.threats_detected.clone(),
                                self.state.settings.clone(),
                            )
                        });
                    match res {
                        Ok(()) => self.set_toast("Canlı koruma başlatıldı.", ToastKind::Success),
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
                if accent_button(ui, "⏹ Durdur", ACCENT_RED, running).clicked() {
                    if let Ok(mut w) = self.state.watcher.lock() {
                        w.stop();
                    }
                    self.set_toast("Canlı koruma durduruldu.", ToastKind::Info);
                }
            });

            ui.add_space(10.0);
            if let Ok(mut auto_q) = self.state.auto_quarantine.lock() {
                if ui
                    .checkbox(
                        &mut *auto_q,
                        "Zararlı tespit edilen dosyaları otomatik olarak karantinaya al (AES-256)",
                    )
                    .changed()
                {
                    let new_val = *auto_q;
                    if let Ok(mut s) = self.state.settings.lock() {
                        s.auto_quarantine = new_val;
                        let _ = s.save(&self.state.data_dir);
                    }
                }
            }
        });

        ui.add_space(14.0);

        // Ransomware Canary Shield (Hidden Decoy Trap)
        let (canary_running, canary_paths) = self
            .state
            .canary
            .lock()
            .map(|c| (c.is_running(), c.decoy_paths()))
            .unwrap_or((false, Vec::new()));

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("🛡 Fidye Yazılımı Yem Kalkanı (Canary Shield)")
                        .size(15.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(10.0);
                let (badge_bg, badge_col, badge_txt) = if canary_running {
                    (
                        egui::Color32::from_rgb(14, 46, 38),
                        ACCENT_GREEN,
                        "● AKTİF (KURULU)",
                    )
                } else {
                    (
                        egui::Color32::from_rgb(44, 30, 34),
                        TEXT_MUTED,
                        "● KAPALI",
                    )
                };
                egui::Frame::none()
                    .fill(badge_bg)
                    .stroke(egui::Stroke::new(1.0_f32, badge_col))
                    .rounding(egui::Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                    .show(ui, |ui| {
                        ui.colored_label(
                            badge_col,
                            egui::RichText::new(badge_txt).size(11.5).strong(),
                        );
                    });
            });

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Belgeler ve Masaüstü klasörlerine gizli (hidden) yem dosyaları yerleştirir. Bir fidye yazılımı bu dosyaları şifrelemeye, değiştirmeye veya silmeye çalışırsa anında kritik alarm üretir.",
                )
                .size(12.5)
                .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if !canary_running {
                    if accent_button(ui, "▶ Başlat", ACCENT_GREEN, true).clicked() {
                        let res = self
                            .state
                            .canary
                            .lock()
                            .map_err(|_| "Canary kilidi alınamadı.".to_string())
                            .and_then(|mut c| {
                                c.start(
                                    self.state.events.clone(),
                                    self.state.threats_detected.clone(),
                                    self.state.settings.clone(),
                                )
                            });
                        match res {
                            Ok(()) => self.set_toast(
                                "Fidye Yazılımı Yem Kalkanı (Canary Shield) başlatıldı.",
                                ToastKind::Success,
                            ),
                            Err(e) => self.set_toast(e, ToastKind::Error),
                        }
                    }
                } else {
                    if accent_button(ui, "⏹ Durdur", ACCENT_RED, true).clicked() {
                        if let Ok(mut c) = self.state.canary.lock() {
                            c.stop();
                        }
                        self.set_toast(
                            "Yem Kalkanı durduruldu ve gizli yem dosyaları temizlendi.",
                            ToastKind::Info,
                        );
                    }
                }

                ui.add_space(8.0);
                if accent_button(ui, "🔔 Güvenli Alarm Testi", ACCENT_AMBER, canary_running)
                    .clicked()
                {
                    let res = self
                        .state
                        .canary
                        .lock()
                        .map_err(|_| "Canary kilidi alınamadı.".to_string())
                        .and_then(|c| c.test_trigger());
                    match res {
                        Ok(msg) => self.set_toast(msg, ToastKind::Info),
                        Err(e) => self.set_toast(e, ToastKind::Error),
                    }
                }
            });

            if !canary_paths.is_empty() {
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new("Aktif Gizli Yem Dosyaları:")
                        .size(12.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                for p in &canary_paths {
                    ui.label(
                        egui::RichText::new(format!("• {}", p))
                            .size(12.0)
                            .color(ACCENT_CYAN),
                    );
                }
            }
        });

        ui.add_space(14.0);

        // Live Event Log
        card_frame(ui, |ui| {
            let events = self
                .state
                .events
                .lock()
                .map(|e| e.clone())
                .unwrap_or_default();

            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("Canlı Olay Günlüğü ({})", events.len()))
                        .size(15.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Günlüğü Temizle").clicked() {
                        if let Ok(mut e) = self.state.events.lock() {
                            e.clear();
                        }
                    }
                });
            });
            ui.add_space(8.0);

            if events.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "İzlenen klasörlere yeni bir dosya eklendiğinde otomatik tarama sonuçları burada görünür.",
                    )
                    .color(TEXT_MUTED),
                );
            } else {
                egui::Grid::new("realtime_events_grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("Saat");
                        ui.strong("Karar");
                        ui.strong("Skor");
                        ui.strong("İşlem");
                        ui.strong("Dosya");
                        ui.end_row();

                        for ev in &events {
                            ui.label(ev.timestamp.format("%H:%M:%S").to_string());
                            verdict_badge(ui, &ev.verdict);
                            ui.label(format!("{}/100", ev.score));
                            ui.label(&ev.action);
                            ui.label(truncate_path(&ev.file_path, 65));
                            ui.end_row();
                        }
                    });
            }
        });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Ayarlar",
            "Windows başlangıç, sistem tepsisi arka plan modu, zamanlanmış tarama ve klasör dışlamalarını yönetin",
        );

        let mut settings_snapshot = self
            .state
            .settings
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();

        // Card 1: General & Startup Settings
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Genel ve Sistem Tepsisi Ayarları")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(10.0);

            if ui
                .checkbox(
                    &mut settings_snapshot.auto_start_windows,
                    "Windows ile Otomatik Başlat (HKCU\\...\\Run)",
                )
                .changed()
            {
                let target = settings_snapshot.auto_start_windows;
                match set_windows_autostart(target) {
                    Ok(()) => {
                        if let Ok(mut s) = self.state.settings.lock() {
                            s.auto_start_windows = target;
                            let _ = s.save(&self.state.data_dir);
                        }
                        self.set_toast(
                            if target {
                                "AegisAV Windows açılışında otomatik başlayacak."
                            } else {
                                "Windows ile otomatik başlatma devre dışı bırakıldı."
                            },
                            ToastKind::Success,
                        );
                    }
                    Err(e) => {
                        settings_snapshot.auto_start_windows = !target;
                        self.set_toast(e, ToastKind::Error);
                    }
                }
            }
            ui.label(
                egui::RichText::new(
                    "   Windows oturumu açıldığında AegisAV otomatik olarak başlatılır.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            if ui
                .checkbox(
                    &mut settings_snapshot.context_menu_enabled,
                    "Windows Sağ Tık Menüsü ('AegisAV ile Tara')",
                )
                .changed()
            {
                let target = settings_snapshot.context_menu_enabled;
                match sync_context_menu(target) {
                    Ok(()) => {
                        if let Ok(mut s) = self.state.settings.lock() {
                            s.context_menu_enabled = target;
                            let _ = s.save(&self.state.data_dir);
                        }
                        self.set_toast(
                            if target {
                                "Windows Explorer sağ tık menüsüne 'AegisAV ile Tara' eklendi."
                            } else {
                                "Windows Explorer sağ tık menüsü kaldırıldı."
                            },
                            ToastKind::Success,
                        );
                    }
                    Err(e) => {
                        settings_snapshot.context_menu_enabled = !target;
                        self.set_toast(e, ToastKind::Error);
                    }
                }
            }
            ui.label(
                egui::RichText::new(
                    "   Dosya veya klasöre sağ tıklayıp 'AegisAV ile Tara' seçeneğiyle doğrudan tarama başlatır (yönetici izni gerekmez).",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            if ui
                .checkbox(
                    &mut settings_snapshot.minimize_to_tray_on_close,
                    "Kapatınca Sistem Tepsisine Küçült",
                )
                .changed()
            {
                let val = settings_snapshot.minimize_to_tray_on_close;
                if let Ok(mut s) = self.state.settings.lock() {
                    s.minimize_to_tray_on_close = val;
                    let _ = s.save(&self.state.data_dir);
                }
                self.set_toast(
                    if val {
                        "Pencere kapatıldığında AegisAV sistem tepsisinde çalışmaya devam edecek."
                    } else {
                        "Pencere kapatıldığında uygulama tamamen kapanacak."
                    },
                    ToastKind::Info,
                );
            }
            ui.label(
                egui::RichText::new(
                    "   Kapatma (X) düğmesine basıldığında canlı koruma arka planda sessizce devam eder. Tamamen kapatmak için sistem tepsisinden 'Çıkış' seçin.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            if ui
                .checkbox(
                    &mut settings_snapshot.auto_quarantine,
                    "Otomatik Karantina (Zararlı dosyaları AES-256 kasasına otomatik taşı)",
                )
                .changed()
            {
                let val = settings_snapshot.auto_quarantine;
                if let Ok(mut aq) = self.state.auto_quarantine.lock() {
                    *aq = val;
                }
                if let Ok(mut s) = self.state.settings.lock() {
                    s.auto_quarantine = val;
                    let _ = s.save(&self.state.data_dir);
                }
                self.set_toast(
                    if val {
                        "Otomatik karantina aktif edildi."
                    } else {
                        "Otomatik karantina kapatıldı."
                    },
                    ToastKind::Success,
                );
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .checkbox(
                        &mut settings_snapshot.desktop_notifications,
                        "Windows Masaüstü Tehdit Bildirimleri",
                    )
                    .changed()
                {
                    let val = settings_snapshot.desktop_notifications;
                    if let Ok(mut s) = self.state.settings.lock() {
                        s.desktop_notifications = val;
                        let _ = s.save(&self.state.data_dir);
                    }
                    self.set_toast(
                        if val {
                            "Windows masaüstü tehdit bildirimleri açıldı."
                        } else {
                            "Windows masaüstü tehdit bildirimleri kapatıldı."
                        },
                        ToastKind::Success,
                    );
                }
                ui.add_space(12.0);
                if accent_button(ui, "🔔 Test Bildirimi Gönder", ACCENT_BLUE, true).clicked() {
                    notify_win::send_threat_notification(
                        "AegisAV Test Bildirimi",
                        "Windows masaüstü tehdit bildirimleri aktif ve düzgün çalışıyor.",
                    );
                    self.set_toast(
                        "Test bildirimi Windows bildirim merkezine gönderildi.",
                        ToastKind::Info,
                    );
                }
            });
            ui.label(
                egui::RichText::new(
                    "   Canlı Koruma veya Fidye Yazılımı Yem Kalkanı (Canary Shield) bir tehdit yakaladığında yerel Windows bildirimi gösterir.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            if ui
                .checkbox(
                    &mut settings_snapshot.auto_scan_usb,
                    "Takılan USB Diskleri Otomatik Tara",
                )
                .changed()
            {
                let val = settings_snapshot.auto_scan_usb;
                if let Ok(mut s) = self.state.settings.lock() {
                    s.auto_scan_usb = val;
                    let _ = s.save(&self.state.data_dir);
                }
                self.set_toast(
                    if val {
                        "Takılan USB diskler otomatik olarak taranacak."
                    } else {
                        "USB disk otomatik taraması kapatıldı."
                    },
                    ToastKind::Success,
                );
            }
            ui.label(
                egui::RichText::new(
                    "   Yeni bir çıkarılabilir USB bellek veya disk takıldığında arka planda otomatik güvenlik taraması başlatır.",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );
        });

        ui.add_space(14.0);

        // Card 2: Scheduled Daily Quick Scan
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Zamanlanmış Günlük Hızlı Tarama")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);

            let mut sched_changed = false;
            if ui
                .checkbox(
                    &mut settings_snapshot.scheduled_scan_enabled,
                    "Her gün belirlenen saatte otomatik Hızlı Tarama başlat",
                )
                .changed()
            {
                sched_changed = true;
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Tarama Saati:").color(TEXT_MUTED));
                let current_label = format!("{:02}:00", settings_snapshot.scheduled_scan_hour);
                egui::ComboBox::from_id_salt("scheduled_scan_hour_combo")
                    .selected_text(current_label)
                    .show_ui(ui, |ui| {
                        for hour in 0u8..=23u8 {
                            let label = format!("{:02}:00", hour);
                            if ui
                                .selectable_value(
                                    &mut settings_snapshot.scheduled_scan_hour,
                                    hour,
                                    label,
                                )
                                .changed()
                            {
                                sched_changed = true;
                            }
                        }
                    });
                ui.add_space(14.0);
                let last_text = settings_snapshot
                    .last_scheduled_scan
                    .as_deref()
                    .unwrap_or("Henüz çalışmadı");
                ui.label(
                    egui::RichText::new(format!("Son Zamanlanmış Tarama: {}", last_text))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });

            if sched_changed {
                if let Ok(mut s) = self.state.settings.lock() {
                    s.scheduled_scan_enabled = settings_snapshot.scheduled_scan_enabled;
                    s.scheduled_scan_hour = settings_snapshot.scheduled_scan_hour;
                    let _ = s.save(&self.state.data_dir);
                }
                self.set_toast(
                    if settings_snapshot.scheduled_scan_enabled {
                        format!(
                            "Günlük Hızlı Tarama her gün {:02}:00 için ayarlandı.",
                            settings_snapshot.scheduled_scan_hour
                        )
                    } else {
                        "Zamanlanmış günlük tarama kapatıldı.".to_string()
                    },
                    ToastKind::Success,
                );
            }
        });

        ui.add_space(14.0);

        // Card 3: Custom Excluded Folders
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Hariç Tutulan Klasörler ({})",
                        settings_snapshot.excluded_dirs.len()
                    ))
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if accent_button(ui, "📁 Klasör Ekle...", ACCENT_BLUE, true).clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            let folder_str = folder.to_string_lossy().to_string();
                            let added = self
                                .state
                                .settings
                                .lock()
                                .map(|mut s| {
                                    let ok = s.add_excluded_dir(folder_str.clone());
                                    if ok {
                                        let _ = s.save(&self.state.data_dir);
                                        if let Ok(mut sc) = self.state.scanner.lock() {
                                            sc.set_excluded_dirs(s.excluded_dirs.clone());
                                        }
                                    }
                                    ok
                                })
                                .unwrap_or(false);
                            if added {
                                self.set_toast(
                                    format!("Klasör dışlama listesine eklendi: {}", folder_str),
                                    ToastKind::Success,
                                );
                            } else {
                                self.set_toast(
                                    "Bu klasör zaten dışlama listesinde bulunuyor.",
                                    ToastKind::Info,
                                );
                            }
                        }
                    }
                });
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Buraya eklenen klasörler Tam Tarama, Hızlı Tarama, Özel Tarama ve Canlı Koruma sırasında atlanır.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            let current_excluded = self
                .state
                .settings
                .lock()
                .map(|s| s.excluded_dirs.clone())
                .unwrap_or_default();

            if current_excluded.is_empty() {
                ui.label(
                    egui::RichText::new("Henüz hariç tutulan klasör eklenmedi.")
                        .color(TEXT_MUTED),
                );
            } else {
                let mut remove_idx: Option<usize> = None;
                for (idx, dir) in current_excluded.iter().enumerate() {
                    egui::Frame::none()
                        .fill(BG_CARD_ALT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("📁  {}", dir))
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new("✕ Kaldır")
                                                    .fill(egui::Color32::from_rgb(96, 28, 32)),
                                            )
                                            .clicked()
                                        {
                                            remove_idx = Some(idx);
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(6.0);
                }

                if let Some(idx) = remove_idx {
                    let removed = self
                        .state
                        .settings
                        .lock()
                        .ok()
                        .and_then(|mut s| {
                            let r = s.remove_excluded_dir(idx);
                            if r.is_some() {
                                let _ = s.save(&self.state.data_dir);
                                if let Ok(mut sc) = self.state.scanner.lock() {
                                    sc.set_excluded_dirs(s.excluded_dirs.clone());
                                }
                            }
                            r
                        });
                    if let Some(removed) = removed {
                        self.set_toast(
                            format!("Dışlama kaldırıldı: {}", removed),
                            ToastKind::Info,
                        );
                    }
                }
            }
        });

        ui.add_space(16.0);

        // Card 4: Optional VirusTotal API v3 Key (Privacy-First Hash Reputation)
        let mut save_vt_key = false;
        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("☁ VirusTotal API v3 Anahtarı")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "virustotal.com'dan ücretsiz alınır; yalnızca SHA-256 sorgulanır, dosya yüklenmez",
                )
                .size(11.5)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.vt_api_key)
                        .password(true)
                        .hint_text("VirusTotal API v3 anahtarınızı yapıştırın...")
                        .desired_width(420.0),
                );
                if accent_button(ui, "Kaydet", ACCENT_CYAN, true).clicked() {
                    save_vt_key = true;
                }
            });
        });

        if save_vt_key {
            let trimmed = self.vt_api_key.trim().to_string();
            self.vt_api_key = trimmed.clone();
            let key_path = self.state.data_dir.join("vt_key.txt");
            if trimmed.is_empty() {
                let _ = fs::remove_file(&key_path);
                self.set_toast("VirusTotal API anahtarı temizlendi.", ToastKind::Info);
            } else {
                match fs::write(&key_path, &trimmed) {
                    Ok(()) => self.set_toast(
                        "VirusTotal API v3 anahtarı kaydedildi.",
                        ToastKind::Success,
                    ),
                    Err(e) => self.set_toast(
                        format!("VirusTotal API anahtarı kaydedilemedi: {}", e),
                        ToastKind::Error,
                    ),
                }
            }
        }
    }

    fn render_reports_whitelist_tab(&mut self, ui: &mut egui::Ui) {
        page_header(
            ui,
            "Raporlar & Güvenli Liste",
            "Kalıcı tarama geçmişi, bağımsız HTML/JSON güvenlik raporları ve SHA-256 güvenli liste (whitelist) yönetimi",
        );

        let total_scans = self.scan_history.len() as u64;
        let total_files: u64 = self.scan_history.iter().map(|e| e.files_scanned).sum();
        let total_signed: u64 = self.scan_history.iter().map(|e| e.signed_safe_count).sum();
        let total_threats: u64 = self.scan_history.iter().map(|e| e.threats_found).sum();
        let wl_count = self.whitelist_entries.len();

        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "Kayıtlı Tarama",
                &format_num(total_scans),
                "Son 100 tarama saklanır",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[1],
                "Toplam Taranan Dosya",
                &format_num(total_files),
                &format!("{} imzalı güvenli", format_num(total_signed)),
                ACCENT_BLUE,
            );
            stat_card(
                &mut cols[2],
                "Tespit Edilen Tehdit",
                &format_num(total_threats),
                if total_threats > 0 {
                    "Geçmiş kayıtlarda tespit var"
                } else {
                    "Tüm kayıtlar temiz"
                },
                if total_threats > 0 {
                    ACCENT_RED
                } else {
                    ACCENT_GREEN
                },
            );
            stat_card(
                &mut cols[3],
                "Güvenli Liste (Whitelist)",
                &wl_count.to_string(),
                "İstisna SHA-256 kaydı",
                ACCENT_GREEN,
            );
        });

        ui.add_space(16.0);

        // --- Section 1: Scan History + Export ---
        let mut do_export_html = false;
        let mut do_export_json = false;
        let mut do_clear_history = false;
        let mut do_refresh = false;

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Tarama Geçmişi")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new("↻ Yenile")
                                .fill(BG_CARD_ALT)
                                .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                                .rounding(egui::Rounding::same(7.0))
                                .min_size(egui::vec2(0.0, 32.0)),
                        )
                        .clicked()
                    {
                        do_refresh = true;
                    }
                    if ui
                        .add_enabled(
                            !self.scan_history.is_empty(),
                            egui::Button::new(
                                egui::RichText::new("🗑 Geçmişi Temizle")
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            )
                            .fill(egui::Color32::from_rgb(108, 28, 34))
                            .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                            .rounding(egui::Rounding::same(7.0))
                            .min_size(egui::vec2(0.0, 32.0)),
                        )
                        .clicked()
                    {
                        do_clear_history = true;
                    }
                    if accent_button(
                        ui,
                        "💾 JSON Kaydet",
                        ACCENT_BLUE,
                        !self.scan_history.is_empty(),
                    )
                    .clicked()
                    {
                        do_export_json = true;
                    }
                    if accent_button(
                        ui,
                        "📄 HTML Raporu Kaydet",
                        ACCENT_CYAN,
                        !self.scan_history.is_empty(),
                    )
                    .clicked()
                    {
                        do_export_html = true;
                    }
                });
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Tamamlanan Hızlı, Tam Sistem ve Özel taramalar otomatik olarak kaydedilir.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            if self.scan_history.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Henüz kaydedilmiş bir tarama bulunmuyor. Bir tarama tamamlandığında burada listelenecektir.",
                    )
                    .color(TEXT_MUTED),
                );
            } else {
                egui::ScrollArea::horizontal()
                    .id_salt("history_table_hscroll")
                    .show(ui, |ui| {
                        egui::Grid::new("scan_history_grid")
                            .striped(true)
                            .num_columns(7)
                            .spacing([14.0, 8.0])
                            .min_col_width(64.0)
                            .show(ui, |ui| {
                                for header in [
                                    "Tarih",
                                    "Mod",
                                    "Hedef",
                                    "Taranan",
                                    "İmzalı Güvenli",
                                    "Tehdit",
                                    "Süre",
                                ] {
                                    ui.label(
                                        egui::RichText::new(header)
                                            .size(12.0)
                                            .strong()
                                            .color(TEXT_MUTED),
                                    );
                                }
                                ui.end_row();

                                for entry in &self.scan_history {
                                    let local_ts: DateTime<Local> =
                                        entry.timestamp.with_timezone(&Local);
                                    ui.label(
                                        egui::RichText::new(
                                            local_ts.format("%d.%m.%Y %H:%M").to_string(),
                                        )
                                        .monospace()
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                    );

                                    let mode_col = match entry.mode.as_str() {
                                        "full" => ACCENT_CYAN,
                                        "quick" => ACCENT_BLUE,
                                        _ => ACCENT_AMBER,
                                    };
                                    let mode_txt = if entry.cancelled {
                                        format!("{} (Durduruldu)", mode_label(&entry.mode))
                                    } else {
                                        mode_label(&entry.mode).to_string()
                                    };
                                    ui.label(
                                        egui::RichText::new(mode_txt)
                                            .size(12.0)
                                            .strong()
                                            .color(mode_col),
                                    );

                                    let target_resp = ui.label(
                                        egui::RichText::new(truncate_path(&entry.target, 48))
                                            .size(12.0)
                                            .color(TEXT_PRIMARY),
                                    );
                                    if !entry.threat_names.is_empty() || entry.target.len() > 48 {
                                        let mut tip = entry.target.clone();
                                        if !entry.threat_names.is_empty() {
                                            tip.push_str("\nTespitler: ");
                                            tip.push_str(&entry.threat_names.join(", "));
                                        }
                                        target_resp.on_hover_text(tip);
                                    }

                                    ui.label(
                                        egui::RichText::new(format_num(entry.files_scanned))
                                            .size(12.0)
                                            .color(TEXT_PRIMARY),
                                    );

                                    ui.label(
                                        egui::RichText::new(format_num(entry.signed_safe_count))
                                            .size(12.0)
                                            .color(ACCENT_GREEN),
                                    );

                                    let (threat_txt, threat_col) = if entry.threats_found > 0 {
                                        (
                                            format!("{} Tehdit", entry.threats_found),
                                            ACCENT_RED,
                                        )
                                    } else {
                                        ("Temiz".to_string(), ACCENT_GREEN)
                                    };
                                    ui.label(
                                        egui::RichText::new(threat_txt)
                                            .size(12.0)
                                            .strong()
                                            .color(threat_col),
                                    );

                                    ui.label(
                                        egui::RichText::new(format_duration(entry.duration_secs))
                                            .monospace()
                                            .size(12.0)
                                            .color(TEXT_MUTED),
                                    );

                                    ui.end_row();
                                }
                            });
                    });
            }
        });

        if do_refresh {
            self.refresh_reports_and_whitelist();
            self.set_toast("Raporlar ve güvenli liste yenilendi.", ToastKind::Info);
        }
        if do_export_html {
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name("AegisAV_Rapor.html")
                .add_filter("HTML", &["html"])
                .save_file()
            {
                match HistoryStore::export_html(&self.scan_history, &path) {
                    Ok(()) => self.set_toast(
                        format!("HTML raporu kaydedildi: {}", path.display()),
                        ToastKind::Success,
                    ),
                    Err(e) => self.set_toast(e, ToastKind::Error),
                }
            }
        }
        if do_export_json {
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name("AegisAV_Gecmis.json")
                .add_filter("JSON", &["json"])
                .save_file()
            {
                match HistoryStore::export_json(&self.scan_history, &path) {
                    Ok(()) => self.set_toast(
                        format!("JSON geçmişi kaydedildi: {}", path.display()),
                        ToastKind::Success,
                    ),
                    Err(e) => self.set_toast(e, ToastKind::Error),
                }
            }
        }
        if do_clear_history {
            HistoryStore::clear(&self.state.data_dir);
            self.scan_history.clear();
            self.set_toast("Tarama geçmişi temizlendi.", ToastKind::Info);
        }

        ui.add_space(16.0);

        // --- Section 2: Visual Whitelist Manager ---
        let mut remove_hash: Option<(String, String)> = None;

        card_frame(ui, |ui| {
            ui.label(
                egui::RichText::new("Güvenli Liste (Whitelist) Yönetimi")
                    .size(16.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Güvenli olarak işaretlediğiniz dosyaların SHA-256 özetleri burada saklanır. Kaldırılan dosyalar sonraki taramalarda yeniden denetlenir.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            if self.whitelist_entries.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Güvenli listede kayıtlı dosya yok. Tarama sonuçlarında 'Güvenli İşaretle (Whitelist)' butonuyla ekleyebilirsiniz.",
                    )
                    .color(TEXT_MUTED),
                );
            } else {
                for (sha256, note) in &self.whitelist_entries {
                    egui::Frame::none()
                        .fill(BG_CARD_ALT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new(if note.is_empty() {
                                            "(Adsız Kayıt)"
                                        } else {
                                            note.as_str()
                                        })
                                        .size(13.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!("SHA-256: {}", sha256))
                                            .monospace()
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("🗑 Kaldır")
                                                        .color(TEXT_PRIMARY),
                                                )
                                                .fill(egui::Color32::from_rgb(108, 28, 34))
                                                .stroke(egui::Stroke::new(1.0_f32, ACCENT_RED))
                                                .rounding(egui::Rounding::same(6.0)),
                                            )
                                            .clicked()
                                        {
                                            remove_hash = Some((sha256.clone(), note.clone()));
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(6.0);
                }
            }
        });

        if let Some((sha256, note)) = remove_hash {
            let res = match self.state.scanner.lock() {
                Ok(mut sc) => sc.remove_from_whitelist(&sha256),
                Err(_) => Err("Tarayıcı kilidi alınamadı.".to_string()),
            };
            match res {
                Ok(()) => {
                    let lower = sha256.to_lowercase();
                    self.whitelisted_hashes.remove(&lower);
                    self.whitelist_entries
                        .retain(|(h, _)| h.to_lowercase() != lower);
                    self.set_toast(
                        format!("'{}' güvenli listeden kaldırıldı.", note),
                        ToastKind::Success,
                    );
                }
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }
    }

    fn render_browser_audit_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.browser_audit_loaded_once && !self.browser_audit_busy {
            self.refresh_browser_audit(ctx);
        }

        page_header(
            ui,
            "Tarayıcı Denetimi",
            "Chrome, Edge ve Brave tarayıcı uzantılarının izin profili ve güvenlik riski analizi",
        );

        let total = self.browser_extensions.len();
        let high_count = self
            .browser_extensions
            .iter()
            .filter(|e| e.risk_level == "Yüksek")
            .count();
        let med_count = self
            .browser_extensions
            .iter()
            .filter(|e| e.risk_level == "Orta")
            .count();
        let low_count = total.saturating_sub(high_count + med_count);

        // Summary Badges
        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "Toplam Uzantı",
                &total.to_string(),
                "Chrome / Edge / Brave",
                ACCENT_CYAN,
            );
            stat_card(
                &mut cols[1],
                "Yüksek Risk",
                &high_count.to_string(),
                "Skor ≥ 60",
                if high_count > 0 { ACCENT_RED } else { ACCENT_GREEN },
            );
            stat_card(
                &mut cols[2],
                "Orta Risk",
                &med_count.to_string(),
                "Skor 30–59",
                if med_count > 0 {
                    ACCENT_AMBER
                } else {
                    ACCENT_GREEN
                },
            );
            stat_card(
                &mut cols[3],
                "Düşük Risk",
                &low_count.to_string(),
                "Skor < 30",
                ACCENT_GREEN,
            );
        });

        ui.add_space(16.0);

        let mut do_scan_exts = false;
        let mut scan_folder_target: Option<String> = None;

        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Tarayıcı Uzantıları")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let btn_label = if self.browser_audit_busy {
                        "⏳ Taranıyor..."
                    } else {
                        "🔍 Uzantıları Tara"
                    };
                    if accent_button(ui, btn_label, ACCENT_BLUE, !self.browser_audit_busy).clicked()
                    {
                        do_scan_exts = true;
                    }
                });
            });

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Yüksek yetkili uzantılar (tüm web sitelerine erişim, çerez okuma, hata ayıklayıcı, proxy veya yerel uygulama iletişimi) öncelikli olarak üstte listelenir.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Filtre:").color(TEXT_MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.browser_filter)
                        .hint_text("Tarayıcı, uzantı adı veya izin ara...")
                        .desired_width(280.0),
                );
                ui.add_space(10.0);
                ui.checkbox(&mut self.browser_risk_only, "Yalnızca Orta / Yüksek Risk");
            });

            ui.add_space(12.0);

            let filter_lower = self.browser_filter.trim().to_lowercase();
            let filtered: Vec<&BrowserExtension> = self
                .browser_extensions
                .iter()
                .filter(|ext| {
                    if self.browser_risk_only && ext.risk_level == "Düşük" {
                        return false;
                    }
                    if filter_lower.is_empty() {
                        return true;
                    }
                    ext.browser.to_lowercase().contains(&filter_lower)
                        || ext.name.to_lowercase().contains(&filter_lower)
                        || ext.id.to_lowercase().contains(&filter_lower)
                        || ext
                            .risk_reasons
                            .iter()
                            .any(|r| r.to_lowercase().contains(&filter_lower))
                        || ext
                            .permissions
                            .iter()
                            .any(|p| p.to_lowercase().contains(&filter_lower))
                })
                .collect();

            if self.browser_audit_busy && self.browser_extensions.is_empty() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        egui::RichText::new("Tarayıcı uzantıları taranıyor...").color(TEXT_MUTED),
                    );
                });
            } else if filtered.is_empty() {
                ui.label(
                    egui::RichText::new(if self.browser_extensions.is_empty() {
                        "Chrome, Edge veya Brave için kurulu uzantı bulunamadı."
                    } else {
                        "Filtreyle eşleşen uzantı bulunamadı."
                    })
                    .color(TEXT_MUTED),
                );
            } else {
                egui::ScrollArea::horizontal()
                    .id_salt("browser_ext_table_scroll")
                    .show(ui, |ui| {
                        egui::Grid::new("browser_ext_grid")
                            .num_columns(6)
                            .striped(true)
                            .spacing([14.0, 10.0])
                            .show(ui, |ui| {
                                for header in [
                                    "Tarayıcı",
                                    "Uzantı Adı",
                                    "Sürüm",
                                    "Risk",
                                    "Risk Nedenleri",
                                    "İşlem",
                                ] {
                                    ui.label(
                                        egui::RichText::new(header)
                                            .size(12.0)
                                            .strong()
                                            .color(TEXT_MUTED),
                                    );
                                }
                                ui.end_row();

                                for ext in filtered {
                                    // Browser badge
                                    let b_col = match ext.browser.as_str() {
                                        "Chrome" => ACCENT_CYAN,
                                        "Edge" => ACCENT_BLUE,
                                        "Brave" => ACCENT_AMBER,
                                        _ => TEXT_PRIMARY,
                                    };
                                    ui.label(
                                        egui::RichText::new(&ext.browser)
                                            .size(12.5)
                                            .strong()
                                            .color(b_col),
                                    );

                                    // Name + ID tooltip
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new(&ext.name)
                                                .size(12.5)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        )
                                        .on_hover_text(format!("ID: {}\nYol: {}", ext.id, ext.path));
                                        ui.label(
                                            egui::RichText::new(&ext.id)
                                                .monospace()
                                                .size(10.5)
                                                .color(TEXT_MUTED),
                                        );
                                    });

                                    // Version
                                    ui.label(
                                        egui::RichText::new(&ext.version)
                                            .monospace()
                                            .size(12.0)
                                            .color(TEXT_MUTED),
                                    );

                                    // Risk Badge
                                    let (bg, col) = match ext.risk_level.as_str() {
                                        "Yüksek" => {
                                            (egui::Color32::from_rgb(64, 20, 24), ACCENT_RED)
                                        }
                                        "Orta" => {
                                            (egui::Color32::from_rgb(58, 40, 14), ACCENT_AMBER)
                                        }
                                        _ => (egui::Color32::from_rgb(14, 48, 38), ACCENT_GREEN),
                                    };
                                    egui::Frame::none()
                                        .fill(bg)
                                        .stroke(egui::Stroke::new(1.0_f32, col))
                                        .rounding(egui::Rounding::same(5.0))
                                        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{} ({})",
                                                    ext.risk_level, ext.risk_score
                                                ))
                                                .size(11.0)
                                                .strong()
                                                .color(col),
                                            );
                                        });

                                    // Risk Reasons
                                    if ext.risk_reasons.is_empty() {
                                        ui.label(
                                            egui::RichText::new("Yüksek riskli izin tespit edilmedi")
                                                .size(12.0)
                                                .color(TEXT_MUTED),
                                        );
                                    } else {
                                        ui.label(
                                            egui::RichText::new(ext.risk_reasons.join(" • "))
                                                .size(12.0)
                                                .color(TEXT_PRIMARY),
                                        );
                                    }

                                    // 1-click "Klasörü Tara" button
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("🔍 Klasörü Tara")
                                                    .size(12.0)
                                                    .color(TEXT_PRIMARY),
                                            )
                                            .fill(egui::Color32::from_rgb(24, 52, 86))
                                            .stroke(egui::Stroke::new(1.0_f32, ACCENT_BLUE))
                                            .rounding(egui::Rounding::same(6.0)),
                                        )
                                        .clicked()
                                    {
                                        scan_folder_target = Some(ext.path.clone());
                                    }

                                    ui.end_row();
                                }
                            });
                    });
            }
        });

        if do_scan_exts {
            self.refresh_browser_audit(ctx);
        }

        if let Some(folder) = scan_folder_target {
            self.custom_scan_path = folder.clone();
            self.active_tab = Tab::Scan;
            self.start_custom_scan(ctx, folder);
        }
    }

    fn render_tools_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        page_header(
            ui,
            "🛠 Araçlar",
            "Dosya kriptografik hash doğrulama, PE yapı analizi, güvenli dosya öğütme ve özel YARA kural test laboratuvarı",
        );

        let mut start_inspect_path: Option<String> = None;
        let mut copy_toast: Option<String> = None;
        let mut start_vt_hash: Option<String> = None;
        let mut start_shred = false;
        let mut save_custom_yara = false;
        let mut start_custom_yara_test = false;

        // Card 1: File Inspector & Hash Verifier
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("🔍 Dosya Müfettişi & Hash Doğrulayıcı")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if self.inspect_busy {
                    ui.spinner();
                    ui.colored_label(ACCENT_CYAN, "İnceleniyor...");
                }
            });
            ui.label(
                egui::RichText::new(
                    "Herhangi bir dosyanın SHA-256 / SHA-512 özetini, Shannon entropisini, Authenticode dijital imzasını ve PE bölümlerini inceleyin.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.inspect_path)
                        .hint_text("İncelenecek dosya yolunu seçin veya yapıştırın...")
                        .desired_width(480.0),
                );
                if ui.button("📂 Dosya Seç").clicked() {
                    if let Some(picked) = rfd::FileDialog::new().pick_file() {
                        let p = picked.to_string_lossy().to_string();
                        self.inspect_path = p.clone();
                        start_inspect_path = Some(p);
                    }
                }
                if accent_button(ui, "🔎 İncele", ACCENT_CYAN, !self.inspect_busy).clicked() {
                    start_inspect_path = Some(self.inspect_path.clone());
                }
            });

            if let Some(ref rep) = self.inspect_report {
                ui.add_space(14.0);
                egui::Frame::none()
                    .fill(BG_CARD_ALT)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(egui::Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());

                        // Summary metrics row
                        ui.horizontal_wrapped(|ui| {
                            mini_metric(ui, "Dosya", &rep.file_name, TEXT_PRIMARY);
                            ui.add_space(14.0);
                            mini_metric(ui, "Boyut", &format_bytes(rep.file_size), ACCENT_CYAN);
                            ui.add_space(14.0);
                            let ent_col = if rep.entropy >= 7.2 {
                                ACCENT_RED
                            } else if rep.entropy >= 6.5 {
                                ACCENT_AMBER
                            } else {
                                ACCENT_GREEN
                            };
                            mini_metric(
                                ui,
                                "Entropi",
                                &format!("{:.3} / 8.000", rep.entropy),
                                ent_col,
                            );
                            ui.add_space(14.0);
                            let (sig_txt, sig_col) = if rep.digitally_signed {
                                ("✓ İmzalı (Authenticode)", ACCENT_GREEN)
                            } else {
                                ("✗ İmzasız", ACCENT_AMBER)
                            };
                            mini_metric(ui, "Dijital İmza", sig_txt, sig_col);
                            ui.add_space(14.0);
                            let pe_txt = if rep.is_pe {
                                format!(
                                    "{} ({} bölüm, {} import)",
                                    if rep.is_64bit { "PE64" } else { "PE32" },
                                    rep.sections.len(),
                                    rep.import_count
                                )
                            } else {
                                "PE Değil".to_string()
                            };
                            mini_metric(ui, "Biçim", &pe_txt, ACCENT_BLUE);
                        });

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // SHA-256 row
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("SHA-256:")
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            ui.label(
                                egui::RichText::new(&rep.sha256)
                                    .monospace()
                                    .size(11.5)
                                    .color(TEXT_PRIMARY),
                            );
                            if ui.small_button("📋 Kopyala").clicked() {
                                ctx.copy_text(rep.sha256.clone());
                                copy_toast = Some("SHA-256 hash panoya kopyalandı.".to_string());
                            }
                            let sha_lower = rep.sha256.to_ascii_lowercase();
                            let vt_busy = self.vt_pending.contains(&sha_lower);
                            let vt_lbl = if vt_busy {
                                "⏳ VT..."
                            } else {
                                "☁ VirusTotal"
                            };
                            if ui
                                .add_enabled(
                                    !vt_busy,
                                    egui::Button::new(vt_lbl)
                                        .fill(egui::Color32::from_rgb(24, 62, 110)),
                                )
                                .clicked()
                            {
                                start_vt_hash = Some(rep.sha256.clone());
                            }
                            if let Some(vt_rep) = self.vt_cache.get(&sha_lower) {
                                render_vt_badge(ui, vt_rep);
                            }
                        });

                        ui.add_space(6.0);

                        // SHA-512 row
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("SHA-512:")
                                    .strong()
                                    .color(TEXT_MUTED),
                            );
                            ui.label(
                                egui::RichText::new(&rep.sha512)
                                    .monospace()
                                    .size(10.5)
                                    .color(TEXT_PRIMARY),
                            );
                            if ui.small_button("📋 Kopyala").clicked() {
                                ctx.copy_text(rep.sha512.clone());
                                copy_toast = Some("SHA-512 hash panoya kopyalandı.".to_string());
                            }
                        });

                        ui.add_space(10.0);

                        // Expected SHA-256 live comparison
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Beklenen SHA-256 ile Karşılaştır:")
                                    .size(12.5)
                                    .color(TEXT_MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.inspect_expected_sha256)
                                    .hint_text("Karşılaştırılacak 64 karakterlik SHA-256 hash...")
                                    .desired_width(420.0),
                            );
                            let expected = self.inspect_expected_sha256.trim();
                            if !expected.is_empty() {
                                if expected.eq_ignore_ascii_case(&rep.sha256) {
                                    ui.colored_label(
                                        ACCENT_GREEN,
                                        egui::RichText::new("✓ Eşleşiyor").strong(),
                                    );
                                } else {
                                    ui.colored_label(
                                        ACCENT_RED,
                                        egui::RichText::new("✗ Eşleşmiyor").strong(),
                                    );
                                }
                            }
                        });

                        // PE Sections table
                        if rep.is_pe && !rep.sections.is_empty() {
                            ui.add_space(12.0);
                            ui.label(
                                egui::RichText::new("PE Bölümleri (Sections)")
                                    .size(13.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            egui::Grid::new("pe_sections_grid")
                                .num_columns(4)
                                .striped(true)
                                .spacing([24.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label(egui::RichText::new("Bölüm Adı").strong().color(TEXT_MUTED));
                                    ui.label(egui::RichText::new("Ham Boyut").strong().color(TEXT_MUTED));
                                    ui.label(egui::RichText::new("Entropi").strong().color(TEXT_MUTED));
                                    ui.label(egui::RichText::new("Çalıştırılabilir").strong().color(TEXT_MUTED));
                                    ui.end_row();

                                    for sec in &rep.sections {
                                        ui.label(
                                            egui::RichText::new(&sec.name)
                                                .monospace()
                                                .color(TEXT_PRIMARY),
                                        );
                                        ui.label(
                                            egui::RichText::new(format_bytes(sec.size as u64))
                                                .color(TEXT_MUTED),
                                        );
                                        let sec_ent_col = if sec.entropy >= 7.2 {
                                            ACCENT_RED
                                        } else if sec.entropy >= 6.5 {
                                            ACCENT_AMBER
                                        } else {
                                            ACCENT_GREEN
                                        };
                                        ui.colored_label(
                                            sec_ent_col,
                                            format!("{:.3}", sec.entropy),
                                        );
                                        if sec.executable {
                                            ui.colored_label(ACCENT_AMBER, "Evet (EXEC)");
                                        } else {
                                            ui.colored_label(TEXT_MUTED, "Hayır");
                                        }
                                        ui.end_row();
                                    }
                                });
                        }
                    });
            }
        });

        ui.add_space(16.0);

        // Card 2: Secure File Shredder
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("🗑 Güvenli Dosya Öğütücü (Secure Shredder)")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if self.shred_busy {
                    ui.spinner();
                    ui.colored_label(ACCENT_RED, "Öğütülüyor...");
                }
            });
            ui.label(
                egui::RichText::new(
                    "Dosyanın içeriğini rastgele baytlar ve sıfırlarla çok geçişli olarak ezer, 0 bayta kısaltır, rastgele ada çevirir ve kalıcı olarak siler. Sistem dizinleri korumalıdır.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                let prev_path = self.shred_path.clone();
                ui.add(
                    egui::TextEdit::singleline(&mut self.shred_path)
                        .hint_text("Kalıcı olarak yok edilecek dosyayı seçin...")
                        .desired_width(480.0),
                );
                if self.shred_path != prev_path {
                    self.shred_confirm_armed = false;
                }
                if ui.button("📂 Dosya Seç").clicked() {
                    if let Some(picked) = rfd::FileDialog::new().pick_file() {
                        self.shred_path = picked.to_string_lossy().to_string();
                        self.shred_confirm_armed = false;
                    }
                }
            });

            ui.add_space(10.0);

            // Pass count selector (1 / 3 / 7)
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Üzerine Yazma Geçiş Sayısı:")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                for (count, label) in [
                    (1u8, "1 geçiş (Hızlı)"),
                    (3u8, "3 geçiş (Önerilen)"),
                    (7u8, "7 geçiş (Maksimum)"),
                ] {
                    let selected = self.shred_passes == count;
                    if ui
                        .selectable_label(selected, egui::RichText::new(label).strong())
                        .clicked()
                    {
                        self.shred_passes = count;
                    }
                }
            });

            ui.add_space(12.0);

            if !self.shred_confirm_armed {
                let can_arm = !self.shred_path.trim().is_empty() && !self.shred_busy;
                if accent_button(ui, "🔥 Dosyayı Güvenli Öğüt", ACCENT_RED, can_arm).clicked() {
                    self.shred_confirm_armed = true;
                }
            } else {
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(56, 20, 24))
                    .stroke(egui::Stroke::new(1.5_f32, ACCENT_RED))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(egui::Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.colored_label(
                            ACCENT_RED,
                            egui::RichText::new("⚠ Emin misin? Bu dosya geri getirilemez!")
                                .size(14.0)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Hedef: {} ({} geçiş)",
                                self.shred_path.trim(),
                                self.shred_passes
                            ))
                            .size(12.0)
                            .color(TEXT_PRIMARY),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if accent_button(
                                ui,
                                "✓ Evet, Kalıcı Olarak Yok Et",
                                ACCENT_RED,
                                !self.shred_busy,
                            )
                            .clicked()
                            {
                                start_shred = true;
                            }
                            if ui.button("İptal").clicked() {
                                self.shred_confirm_armed = false;
                            }
                        });
                    });
            }

            if let Some(ref last) = self.shred_last_result {
                ui.add_space(10.0);
                ui.colored_label(ACCENT_GREEN, format!("✓ {}", last));
            }
        });

        ui.add_space(16.0);

        // Card 3: Custom YARA Rule Editor & Live File Test Lab
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("🧩 Özel YARA Kural Editörü & Test Laboratuvarı")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if self.yara_test_busy {
                    ui.spinner();
                    ui.colored_label(ACCENT_CYAN, "Test ediliyor...");
                }
            });
            ui.label(
                egui::RichText::new(
                    "Kendi YARA-X kurallarınızı yazın, AES-256-GCM şifreli olarak kaydedin (custom_rules.aysrc) ve herhangi bir dosya üzerinde canlı test edin (maks. 25 MB).",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);

            egui::ScrollArea::vertical()
                .id_salt("custom_yara_editor_scroll")
                .max_height(220.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.yara_custom_source)
                            .code_editor()
                            .desired_rows(10)
                            .desired_width(f32::INFINITY)
                            .hint_text("rule Ornek_Kural { strings: $a = \"test\" condition: $a }"),
                    );
                });

            ui.add_space(10.0);

            ui.horizontal(|ui| {
                if accent_button(
                    ui,
                    "✓ Doğrula & Şifreli Kaydet",
                    ACCENT_GREEN,
                    !self.yara_test_busy,
                )
                .clicked()
                {
                    save_custom_yara = true;
                }
                if let Some((ok, ref msg)) = self.yara_editor_status {
                    ui.add_space(8.0);
                    ui.colored_label(if ok { ACCENT_GREEN } else { ACCENT_RED }, msg);
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.yara_test_file_path)
                        .hint_text("Kuralın test edileceği dosya yolunu seçin veya yapıştırın...")
                        .desired_width(440.0),
                );
                if ui.button("📂 Dosya Seç...").clicked() {
                    if let Some(picked) = rfd::FileDialog::new().pick_file() {
                        self.yara_test_file_path = picked.to_string_lossy().to_string();
                    }
                }
                let can_test =
                    !self.yara_test_file_path.trim().is_empty() && !self.yara_test_busy;
                if accent_button(ui, "▶ Kuralı Dosyada Test Et", ACCENT_CYAN, can_test).clicked() {
                    start_custom_yara_test = true;
                }
            });

            if let Some(ref res) = self.yara_test_result {
                ui.add_space(12.0);
                egui::Frame::none()
                    .fill(BG_CARD_ALT)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(egui::Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        match res {
                            Ok((rule_count, matches, file_name)) => {
                                ui.horizontal_wrapped(|ui| {
                                    mini_metric(ui, "Hedef Dosya", file_name, TEXT_PRIMARY);
                                    ui.add_space(14.0);
                                    mini_metric(
                                        ui,
                                        "Derlenen Kural",
                                        &rule_count.to_string(),
                                        ACCENT_CYAN,
                                    );
                                    ui.add_space(14.0);
                                    let (status_txt, status_col) = if matches.is_empty() {
                                        ("Eşleşme bulunmadı", ACCENT_GREEN)
                                    } else {
                                        ("Eşleşme Tespit Edildi", ACCENT_AMBER)
                                    };
                                    mini_metric(ui, "Sonuç", status_txt, status_col);
                                });

                                if !matches.is_empty() {
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new("Eşleşen Kurallar:")
                                            .size(12.5)
                                            .strong()
                                            .color(TEXT_MUTED),
                                    );
                                    ui.add_space(4.0);
                                    for rule_name in matches {
                                        ui.label(
                                            egui::RichText::new(format!("• {}", rule_name))
                                                .monospace()
                                                .strong()
                                                .color(ACCENT_AMBER),
                                        );
                                    }
                                } else {
                                    ui.add_space(6.0);
                                    ui.colored_label(
                                        TEXT_MUTED,
                                        "Eşleşme bulunmadı — dosya tanımlı özel YARA kurallarıyla eşleşmedi.",
                                    );
                                }
                            }
                            Err(err) => {
                                ui.colored_label(
                                    ACCENT_RED,
                                    egui::RichText::new(format!("✗ {}", err)).strong(),
                                );
                            }
                        }
                    });
            }
        });

        if let Some(msg) = copy_toast {
            self.set_toast(msg, ToastKind::Info);
        }
        if let Some(hash) = start_vt_hash {
            self.start_vt_lookup(ctx, hash);
        }
        if let Some(path) = start_inspect_path {
            self.start_file_inspect(ctx, path);
        }
        if start_shred {
            self.start_file_shred(ctx);
        }
        if save_custom_yara {
            match YaraEngine::save_custom_source_encrypted(
                &self.state.data_dir,
                &self.yara_custom_source,
            ) {
                Ok(count) => {
                    let msg = format!(
                        "{} özel YARA kuralı doğrulandı ve AES-256-GCM şifreli olarak kaydedildi.",
                        count
                    );
                    self.yara_editor_status = Some((true, format!("✓ {}", msg)));
                    self.set_toast(msg, ToastKind::Success);
                }
                Err(e) => {
                    self.yara_editor_status = Some((false, format!("✗ {}", e)));
                    self.set_toast(e, ToastKind::Error);
                }
            }
        }
        if start_custom_yara_test {
            self.start_custom_yara_test(ctx);
        }
    }
}

// --- UI Helpers ---

fn setup_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_APP;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = egui::Color32::from_rgb(10, 14, 20);
    visuals.faint_bg_color = egui::Color32::from_rgb(20, 26, 36);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.rounding = egui::Rounding::same(7.0);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(38, 50, 70);
    visuals.widgets.hovered.rounding = egui::Rounding::same(7.0);
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(46, 62, 86);
    visuals.widgets.active.rounding = egui::Rounding::same(7.0);
    visuals.selection.bg_fill = ACCENT_BLUE;
    ctx.set_visuals(visuals);
}

fn setup_fonts(ctx: &egui::Context) {
    #[cfg(windows)]
    {
        if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
            let mut fonts = egui::FontDefinitions::default();
            fonts
                .font_data
                .insert("segoe_ui".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".to_owned());
            ctx.set_fonts(fonts);
        }
    }
}

fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(
        egui::RichText::new(title)
            .size(22.0)
            .strong()
            .color(TEXT_PRIMARY),
    );
    ui.label(egui::RichText::new(subtitle).size(12.5).color(TEXT_MUTED));
    ui.add_space(14.0);
}

fn card_frame(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::same(16.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn stat_card(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    sub: &str,
    accent: egui::Color32,
) {
    egui::Frame::none()
        .fill(BG_CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(label).size(12.0).color(TEXT_MUTED));
            ui.add_space(4.0);
            ui.label(egui::RichText::new(value).size(22.0).strong().color(accent));
            ui.add_space(2.0);
            ui.label(egui::RichText::new(sub).size(11.0).color(TEXT_MUTED));
        });
}

fn accent_button(
    ui: &mut egui::Ui,
    text: &str,
    color: egui::Color32,
    enabled: bool,
) -> egui::Response {
    let fill = egui::Color32::from_rgb(
        (color.r() as u16 * 3 / 5) as u8,
        (color.g() as u16 * 3 / 5) as u8,
        (color.b() as u16 * 3 / 5) as u8,
    );
    ui.add_enabled(
        enabled,
        egui::Button::new(egui::RichText::new(text).strong().color(TEXT_PRIMARY))
            .fill(fill)
            .stroke(egui::Stroke::new(1.0_f32, color))
            .rounding(egui::Rounding::same(8.0))
            .min_size(egui::vec2(0.0, 34.0)),
    )
}

fn mini_metric(ui: &mut egui::Ui, label: &str, val: &str, color: egui::Color32) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("{}:", label)).color(TEXT_MUTED));
        ui.label(egui::RichText::new(val).strong().color(color));
    });
}

fn verdict_label(v: &ThreatLevel) -> &'static str {
    match v {
        ThreatLevel::Clean => "TEMİZ",
        ThreatLevel::Suspicious => "ŞÜPHELİ",
        ThreatLevel::Malicious => "ZARARLI",
    }
}

fn verdict_badge(ui: &mut egui::Ui, v: &ThreatLevel) {
    let (bg, col) = match v {
        ThreatLevel::Clean => (egui::Color32::from_rgb(14, 48, 38), ACCENT_GREEN),
        ThreatLevel::Suspicious => (egui::Color32::from_rgb(58, 40, 14), ACCENT_AMBER),
        ThreatLevel::Malicious => (egui::Color32::from_rgb(64, 20, 24), ACCENT_RED),
    };
    egui::Frame::none()
        .fill(bg)
        .stroke(egui::Stroke::new(1.0_f32, col))
        .rounding(egui::Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(verdict_label(v))
                    .size(11.0)
                    .strong()
                    .color(col),
            );
        });
}

fn render_vt_badge(ui: &mut egui::Ui, report: &VirusTotalReport) {
    let (label, bg, fg) = if !report.found {
        (
            "VT: Kayıt Yok".to_string(),
            egui::Color32::from_rgb(51, 65, 85),
            TEXT_PRIMARY,
        )
    } else if report.malicious > 0 {
        (
            format!("VT: {}/{} Zararlı", report.malicious, report.total_engines),
            egui::Color32::from_rgb(127, 29, 29),
            egui::Color32::from_rgb(254, 202, 202),
        )
    } else if report.suspicious > 0 {
        (
            format!("VT: {}/{} Şüpheli", report.suspicious, report.total_engines),
            egui::Color32::from_rgb(120, 53, 15),
            egui::Color32::from_rgb(253, 230, 138),
        )
    } else {
        (
            format!("VT: 0/{} Temiz", report.total_engines),
            egui::Color32::from_rgb(6, 78, 59),
            egui::Color32::from_rgb(167, 243, 208),
        )
    };

    let tooltip = if report.found {
        let mut tip = format!(
            "VirusTotal Raporu\nSHA-256: {}\nZararlı: {} | Şüpheli: {} | Zararsız: {} | Tespit Yok: {} (Toplam: {})",
            report.sha256,
            report.malicious,
            report.suspicious,
            report.harmless,
            report.undetected,
            report.total_engines
        );
        if let Some(ref lbl) = report.threat_label {
            tip.push_str(&format!("\nTehdit Etiketi: {}", lbl));
        }
        tip.push_str(&format!("\n{}", report.permalink));
        tip
    } else {
        format!(
            "VirusTotal veritabanında bu SHA-256 için kayıt yok.\n{}",
            report.permalink
        )
    };

    let resp = egui::Frame::none()
        .fill(bg)
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).size(11.0).strong().color(fg));
        })
        .response;
    resp.on_hover_text(tooltip);
}

enum ReportRowAction {
    None,
    Quarantine,
    Whitelist,
    VirusTotal,
}

/// Renders a single scan report row. Returns the clicked action (Quarantine, Whitelist, or VirusTotal).
fn render_scan_report_row(
    ui: &mut egui::Ui,
    rep: &ScanReport,
    already_quarantined: bool,
    vt_report: Option<&VirusTotalReport>,
    vt_pending: bool,
) -> ReportRowAction {
    let mut action = ReportRowAction::None;
    egui::Frame::none()
        .fill(BG_CARD_ALT)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                verdict_badge(ui, &rep.verdict);
                ui.label(
                    egui::RichText::new(&rep.file_name)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(format!("Skor: {}/100", rep.score))
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                if rep.digitally_signed {
                    ui.colored_label(ACCENT_GREEN, egui::RichText::new("✓ İmzalı").size(11.5));
                }
                if let Some(vt) = vt_report {
                    render_vt_badge(ui, vt);
                }

                if rep.verdict != ThreatLevel::Clean {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let vt_lbl = if vt_pending {
                            "⏳ VT..."
                        } else {
                            "☁ VirusTotal"
                        };
                        if ui
                            .add_enabled(
                                !vt_pending,
                                egui::Button::new(vt_lbl)
                                    .fill(egui::Color32::from_rgb(24, 62, 110)),
                            )
                            .clicked()
                        {
                            action = ReportRowAction::VirusTotal;
                        }
                        if already_quarantined {
                            ui.colored_label(ACCENT_GREEN, "✓ Karantinada");
                        } else {
                            if ui
                                .add(
                                    egui::Button::new("🔒 Karantinaya Al")
                                        .fill(egui::Color32::from_rgb(120, 32, 36)),
                                )
                                .clicked()
                            {
                                action = ReportRowAction::Quarantine;
                            }
                            if ui
                                .add(
                                    egui::Button::new("✓ Güvenli İşaretle (Whitelist)")
                                        .fill(egui::Color32::from_rgb(20, 82, 58)),
                                )
                                .clicked()
                            {
                                action = ReportRowAction::Whitelist;
                            }
                        }
                    });
                }
            });

            ui.label(
                egui::RichText::new(truncate_path(&rep.file_path, 110))
                    .size(11.5)
                    .color(TEXT_MUTED),
            );

            for f in &rep.findings {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(ACCENT_AMBER, format!("• [{}]", f.rule_name));
                    ui.label(egui::RichText::new(&f.description).size(12.0));
                    ui.colored_label(ACCENT_RED, format!("(+{})", f.score));
                });
            }
        });
    action
}

fn truncate_path(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let keep = max_chars.saturating_sub(3);
        let tail: String = s.chars().skip(count - keep).collect();
        format!("...{}", tail)
    }
}

fn format_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out.chars().rev().collect()
}

fn extract_ip(addr: &str) -> Option<String> {
    if addr.starts_with('[') {
        // IPv6 [addr]:port
        let end = addr.find(']')?;
        let ip = &addr[1..end];
        if ip == "::" || ip == "::1" {
            None
        } else {
            Some(ip.to_string())
        }
    } else {
        let ip = addr.split(':').next()?;
        if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "*" || ip.is_empty() {
            None
        } else {
            Some(ip.to_string())
        }
    }
}
