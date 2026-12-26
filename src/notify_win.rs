use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const RATE_LIMIT_INTERVAL: Duration = Duration::from_secs(4);

static LAST_NOTIFICATION: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

#[cfg(windows)]
fn sanitize_single_line(input: &str, max_chars: usize) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                ' '
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > max_chars {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_string()
    }
}

#[cfg(windows)]
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(windows)]
fn escape_ps_single_quoted(input: &str) -> String {
    input.replace('\'', "''")
}

/// Sends a native Windows desktop toast notification (with NotifyIcon balloon fallback).
/// Rate-limited to at most 1 notification every 4 seconds and executed on a detached
/// background thread so it never blocks callers.
pub fn send_threat_notification(title: &str, message: &str) {
    let lock = LAST_NOTIFICATION.get_or_init(|| Mutex::new(None));
    {
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if let Some(prev) = *guard {
            if prev.elapsed() < RATE_LIMIT_INTERVAL {
                return;
            }
        }
        *guard = Some(Instant::now());
    }

    let title_owned = title.to_string();
    let message_owned = message.to_string();

    std::thread::spawn(move || {
        send_notification_blocking(&title_owned, &message_owned);
    });
}

#[cfg(windows)]
fn send_notification_blocking(title: &str, message: &str) {
    let safe_title = sanitize_single_line(title, 120);
    let safe_msg = sanitize_single_line(message, 240);

    let title_xml = escape_ps_single_quoted(&escape_xml(&safe_title));
    let msg_xml = escape_ps_single_quoted(&escape_xml(&safe_msg));
    let title_ps = escape_ps_single_quoted(&safe_title);
    let msg_ps = escape_ps_single_quoted(&safe_msg);

    let ps_script = format!(
        concat!(
            "$ErrorActionPreference = 'Stop'; ",
            "try {{ ",
            "  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; ",
            "  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; ",
            "  $xmlStr = '<toast><visual><binding template=\"ToastText02\"><text id=\"1\">{title_xml}</text><text id=\"2\">{msg_xml}</text></binding></visual></toast>'; ",
            "  $doc = New-Object Windows.Data.Xml.Dom.XmlDocument; ",
            "  $doc.LoadXml($xmlStr); ",
            "  $toast = [Windows.UI.Notifications.ToastNotification]::new($doc); ",
            "  $appId = '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe'; ",
            "  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast); ",
            "}} catch {{ ",
            "  try {{ ",
            "    Add-Type -AssemblyName System.Windows.Forms; ",
            "    Add-Type -AssemblyName System.Drawing; ",
            "    $n = New-Object System.Windows.Forms.NotifyIcon; ",
            "    $n.Icon = [System.Drawing.SystemIcons]::Shield; ",
            "    $n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning; ",
            "    $n.BalloonTipTitle = '{title_ps}'; ",
            "    $n.BalloonTipText = '{msg_ps}'; ",
            "    $n.Visible = $true; ",
            "    $n.ShowBalloonTip(5000); ",
            "    Start-Sleep -Milliseconds 5500; ",
            "    $n.Dispose(); ",
            "  }} catch {{}} ",
            "}}"
        ),
        title_xml = title_xml,
        msg_xml = msg_xml,
        title_ps = title_ps,
        msg_ps = msg_ps,
    );

    let _ = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
fn send_notification_blocking(_title: &str, _message: &str) {}
