use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

const MAX_HISTORY_ENTRIES: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub mode: String,
    pub target: String,
    pub files_scanned: u64,
    pub signed_safe_count: u64,
    pub threats_found: u64,
    pub duration_secs: u64,
    pub cancelled: bool,
    #[serde(default)]
    pub threat_names: Vec<String>,
}

pub struct HistoryStore;

impl HistoryStore {
    fn history_path(data_dir: &Path) -> PathBuf {
        data_dir.join("history.json")
    }

    pub fn load(data_dir: &Path) -> Vec<ScanHistoryEntry> {
        let path = Self::history_path(data_dir);
        if !path.exists() {
            return Vec::new();
        }
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<ScanHistoryEntry>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn append(data_dir: &Path, entry: ScanHistoryEntry) {
        let mut entries = Self::load(data_dir);
        entries.insert(0, entry);
        if entries.len() > MAX_HISTORY_ENTRIES {
            entries.truncate(MAX_HISTORY_ENTRIES);
        }
        let _ = fs::create_dir_all(data_dir);
        if let Ok(json) = serde_json::to_string_pretty(&entries) {
            let _ = fs::write(Self::history_path(data_dir), json);
        }
    }

    pub fn clear(data_dir: &Path) {
        let _ = fs::create_dir_all(data_dir);
        let _ = fs::write(Self::history_path(data_dir), "[]");
    }

    pub fn export_json(entries: &[ScanHistoryEntry], out_path: &Path) -> Result<(), String> {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(entries)
            .map_err(|e| format!("JSON serileştirme hatası: {}", e))?;
        fs::write(out_path, json).map_err(|e| format!("JSON dosyası yazılamadı: {}", e))
    }

    pub fn export_html(entries: &[ScanHistoryEntry], out_path: &Path) -> Result<(), String> {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let total_scans = entries.len();
        let total_files: u64 = entries.iter().map(|e| e.files_scanned).sum();
        let total_signed: u64 = entries.iter().map(|e| e.signed_safe_count).sum();
        let total_threats: u64 = entries.iter().map(|e| e.threats_found).sum();
        let generated_at = Local::now().format("%d.%m.%Y %H:%M:%S").to_string();

        let mut rows_html = String::new();
        if entries.is_empty() {
            rows_html.push_str(
                r#"<tr><td colspan="8" class="empty">Henüz kaydedilmiş bir tarama geçmişi bulunmuyor.</td></tr>"#,
            );
        } else {
            for entry in entries {
                let local_ts: DateTime<Local> = entry.timestamp.with_timezone(&Local);
                let ts_str = html_escape(&local_ts.format("%d.%m.%Y %H:%M:%S").to_string());
                let mode_str = html_escape(mode_label(&entry.mode));
                let target_str = html_escape(&entry.target);
                let files_str = format_num(entry.files_scanned);
                let signed_str = format_num(entry.signed_safe_count);
                let dur_str = format_duration(entry.duration_secs);

                let threat_badge = if entry.threats_found > 0 {
                    format!(
                        r#"<span class="badge badge-danger">{} Tehdit</span>"#,
                        entry.threats_found
                    )
                } else {
                    r#"<span class="badge badge-clean">Temiz</span>"#.to_string()
                };

                let status_badge = if entry.cancelled {
                    r#"<span class="badge badge-warn">Durduruldu</span>"#
                } else {
                    r#"<span class="badge badge-ok">Tamamlandı</span>"#
                };

                let threats_detail = if entry.threat_names.is_empty() {
                    String::new()
                } else {
                    let joined = entry
                        .threat_names
                        .iter()
                        .map(|n| html_escape(n))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(r#"<div class="threat-list">Tespitler: {}</div>"#, joined)
                };

                rows_html.push_str(&format!(
                    r#"<tr>
  <td class="mono">{}</td>
  <td><span class="mode-pill">{}</span></td>
  <td class="target-cell"><div>{}</div>{}</td>
  <td class="num">{}</td>
  <td class="num signed">{}</td>
  <td>{}</td>
  <td>{}</td>
  <td class="mono">{}</td>
</tr>
"#,
                    ts_str,
                    mode_str,
                    target_str,
                    threats_detail,
                    files_str,
                    signed_str,
                    threat_badge,
                    status_badge,
                    dur_str
                ));
            }
        }

        let html = format!(
            r#"<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AegisAV — Güvenlik Tarama Raporu</title>
<style>
  :root {{
    --bg: #0d1117;
    --card: #161d29;
    --card-alt: #1c2534;
    --border: #2a364a;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --cyan: #22d3ee;
    --blue: #3b82f6;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 32px 24px;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: 16px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }}
  h1 {{ font-size: 26px; font-weight: 700; color: var(--text); }}
  .brand-accent {{ color: var(--cyan); }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .meta {{ color: var(--muted); font-size: 12.5px; text-align: right; }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 26px;
  }}
  .stat-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
  }}
  .stat-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .stat-value {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
  .c-cyan {{ color: var(--cyan); }}
  .c-blue {{ color: var(--blue); }}
  .c-green {{ color: var(--green); }}
  .c-red {{ color: var(--red); }}
  .panel {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  .panel-header {{
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    font-size: 15px;
    font-weight: 600;
    color: var(--text);
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{
    text-align: left;
    padding: 11px 14px;
    background: var(--card-alt);
    color: var(--muted);
    font-weight: 600;
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: .03em;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }}
  td {{
    padding: 11px 14px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: rgba(59, 130, 246, 0.05); }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 12px; white-space: nowrap; color: var(--muted); }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .signed {{ color: var(--green); }}
  .target-cell {{ max-width: 340px; word-break: break-word; }}
  .threat-list {{ margin-top: 4px; font-size: 11.5px; color: var(--red); }}
  .mode-pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: rgba(59, 130, 246, 0.16);
    border: 1px solid rgba(59, 130, 246, 0.4);
    color: #93c5fd;
    font-size: 11.5px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 11.5px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .badge-clean {{ background: rgba(16, 185, 129, 0.15); border: 1px solid var(--green); color: var(--green); }}
  .badge-danger {{ background: rgba(239, 68, 68, 0.16); border: 1px solid var(--red); color: var(--red); }}
  .badge-ok {{ background: rgba(34, 211, 238, 0.12); border: 1px solid var(--cyan); color: var(--cyan); }}
  .badge-warn {{ background: rgba(245, 158, 11, 0.15); border: 1px solid var(--amber); color: var(--amber); }}
  .empty {{ text-align: center; padding: 36px; color: var(--muted); }}
  footer {{
    margin-top: 20px;
    text-align: center;
    font-size: 12px;
    color: var(--muted);
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1><span class="brand-accent">AegisAV</span> Güvenlik Tarama Raporu</h1>
      <div class="subtitle">Yerel Rust Antivirüs • YARA Forge Core &amp; Authenticode Doğrulama Motoru</div>
    </div>
    <div class="meta">
      Oluşturulma Tarihi: <strong>{}</strong><br>
      Kayıtlı Tarama Sayısı: <strong>{}</strong>
    </div>
  </header>

  <section class="stats">
    <div class="stat-card">
      <div class="stat-label">Toplam Tarama</div>
      <div class="stat-value c-cyan">{}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Taranan Dosya</div>
      <div class="stat-value c-blue">{}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">İmzalı Güvenli Dosya</div>
      <div class="stat-value c-green">{}</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Tespit Edilen Tehdit</div>
      <div class="stat-value {}">{}</div>
    </div>
  </section>

  <section class="panel">
    <div class="panel-header">Tarama Geçmişi Tablosu</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Tarih</th>
            <th>Mod</th>
            <th>Hedef</th>
            <th style="text-align:right">Taranan</th>
            <th style="text-align:right">İmzalı Güvenli</th>
            <th>Tehdit</th>
            <th>Durum</th>
            <th>Süre</th>
          </tr>
        </thead>
        <tbody>
          {}
        </tbody>
      </table>
    </div>
  </section>

  <footer>AegisAV — %100 Yerel Windows Güvenlik Raporu</footer>
</div>
</body>
</html>
"#,
            html_escape(&generated_at),
            total_scans,
            format_num(total_scans as u64),
            format_num(total_files),
            format_num(total_signed),
            if total_threats > 0 { "c-red" } else { "c-green" },
            format_num(total_threats),
            rows_html
        );

        fs::write(out_path, html).map_err(|e| format!("HTML raporu yazılamadı: {}", e))
    }
}

pub fn mode_label(mode: &str) -> &'static str {
    match mode {
        "quick" => "Hızlı Tarama",
        "full" => "Tam Sistem",
        "custom" => "Özel Tarama",
        "cli" => "CLI Tarama",
        _ => "Tarama",
    }
}

pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{} sn", secs)
    } else if secs < 3600 {
        format!("{} dk {} sn", secs / 60, secs % 60)
    } else {
        format!("{} sa {} dk", secs / 3600, (secs % 3600) / 60)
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

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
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
    fn history_append_load_export_json_and_html_xss_escape() {
        let tmp = TempTestDir::new("history");
        let data_dir = tmp.path().join("data");

        assert!(HistoryStore::load(&data_dir).is_empty());

        let xss_target = r#"C:\Temp\<script>alert("xss")</script>"#.to_string();
        let xss_threat = r#"<script>steal()</script> & 'bad'"#.to_string();

        let entry = ScanHistoryEntry {
            id: "hist-1".to_string(),
            timestamp: Utc::now(),
            mode: "custom".to_string(),
            target: xss_target.clone(),
            files_scanned: 42,
            signed_safe_count: 10,
            threats_found: 1,
            duration_secs: 5,
            cancelled: false,
            threat_names: vec![xss_threat.clone()],
        };

        HistoryStore::append(&data_dir, entry);
        let loaded = HistoryStore::load(&data_dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "hist-1");
        assert_eq!(loaded[0].target, xss_target);
        assert_eq!(loaded[0].threat_names, vec![xss_threat]);

        // Export JSON and verify roundtrip
        let json_path = tmp.path().join("report.json");
        HistoryStore::export_json(&loaded, &json_path).unwrap();
        let json_raw = fs::read_to_string(&json_path).unwrap();
        let parsed: Vec<ScanHistoryEntry> = serde_json::from_str(&json_raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].files_scanned, 42);

        // Export HTML and verify <script> tags are properly escaped
        let html_path = tmp.path().join("report.html");
        HistoryStore::export_html(&loaded, &html_path).unwrap();
        let html_raw = fs::read_to_string(&html_path).unwrap();
        assert!(
            !html_raw.contains("<script>"),
            "HTML export must not contain unescaped <script> tags"
        );
        assert!(html_raw.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
        assert!(html_raw.contains("&lt;script&gt;steal()&lt;/script&gt; &amp; &#39;bad&#39;"));
    }
}
