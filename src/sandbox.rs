use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use uuid::Uuid;

use crate::models::{DetectionFinding, SandboxReport, SpawnedProcess, ThreatLevel};

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::mem::{size_of, zeroed};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::ptr::{null, null_mut};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
#[cfg(windows)]
use windows_sys::Win32::Security::{
    CreateRestrictedToken, SetTokenInformation, TokenIntegrityLevel, DISABLE_MAX_PRIVILEGE,
    SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
#[cfg(windows)]
use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcess,
    OpenProcessToken, QueryFullProcessImageNameW, ResumeThread, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};

#[cfg(windows)]
const SANDBOX_STDOUT_LOG: &str = "_aegis_stdout.log";

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn get_process_name(pid: u32) -> String {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return format!("pid-{}", pid);
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok != 0 && size > 0 {
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or(full)
        } else {
            format!("pid-{}", pid)
        }
    }
}

#[cfg(windows)]
fn is_noise_remote(remote_addr: &str) -> bool {
    let trimmed = remote_addr.trim();
    if trimmed.is_empty()
        || trimmed == "*:*"
        || trimmed == "0.0.0.0:0"
        || trimmed == "0.0.0.0:*"
        || trimmed == "[::]:0"
        || trimmed == "[::]:*"
        || trimmed.starts_with("127.")
        || trimmed.starts_with("[::1]")
    {
        return true;
    }
    false
}

#[cfg(windows)]
fn collect_network_attempts(
    spawned_map: &HashMap<u32, String>,
    seen: &mut HashSet<String>,
    attempts: &mut Vec<String>,
) {
    if spawned_map.is_empty() {
        return;
    }
    let mut cmd = std::process::Command::new("netstat");
    cmd.arg("-ano").creation_flags(CREATE_NO_WINDOW);

    let Ok(output) = cmd.output() else {
        return;
    };

    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto = parts[0];
        if proto != "TCP" && proto != "UDP" {
            continue;
        }

        let (remote_addr, pid_str) = if proto == "TCP" && parts.len() >= 5 {
            (parts[2], parts[4])
        } else if proto == "UDP" && parts.len() >= 4 {
            (parts[2], parts[3])
        } else {
            continue;
        };

        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        if let Some(proc_name) = spawned_map.get(&pid) {
            if is_noise_remote(remote_addr) {
                continue;
            }
            let entry = format!("{} -> {} ({})", proto, remote_addr, proc_name);
            if seen.insert(entry.clone()) {
                attempts.push(entry);
            }
        }
    }
}

fn snapshot_dir(dir: &Path) -> HashMap<String, (u64, std::time::SystemTime)> {
    let mut map = HashMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    map.insert(name, (meta.len(), modified));
                }
            }
        }
    }
    map
}

#[cfg(windows)]
pub fn run_in_sandbox(
    data_dir: &Path,
    target_path: &Path,
    timeout_secs: u64,
) -> Result<SandboxReport, String> {
    if !target_path.exists() || !target_path.is_file() {
        return Err(format!("Sandbox hedef dosyası bulunamadı: {}", target_path.display()));
    }

    let run_id = Uuid::new_v4().to_string()[..8].to_string();
    let sandbox_dir = data_dir.join("sandbox").join(&run_id);
    fs::create_dir_all(&sandbox_dir)
        .map_err(|e| format!("İzole sandbox klasörü oluşturulamadı: {}", e))?;

    // Allow Low Integrity sandboxed processes to write ONLY inside this isolated folder
    // (everywhere else on Windows remains Medium/High Integrity and write-protected!)
    let _ = std::process::Command::new("icacls")
        .arg(&sandbox_dir)
        .args(["/setintegritylevel", "(OI)(CI)L", "/Q"])
        .output();

    let file_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "sample.exe".to_string());
    let sample_copy = sandbox_dir.join(&file_name);
    fs::copy(target_path, &sample_copy)
        .map_err(|e| format!("Dosya sandbox klasörüne kopyalanamadı: {}", e))?;

    let initial_files = snapshot_dir(&sandbox_dir);

    // Build command line based on file extension
    let ext = sample_copy
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let cmd_str = match ext.as_str() {
        "bat" | "cmd" => format!("cmd.exe /c \"{}\"", sample_copy.display()),
        "ps1" => format!(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            sample_copy.display()
        ),
        _ => format!("\"{}\"", sample_copy.display()),
    };

    let mut cmd_wide = to_wide(&cmd_str);
    let cwd_wide = to_wide(&sandbox_dir.to_string_lossy());

    let start_time = Instant::now();
    let mut spawned_map: HashMap<u32, String> = HashMap::new();
    let mut network_seen: HashSet<String> = HashSet::new();
    let mut network_attempts: Vec<String> = Vec::new();
    let mut timed_out = false;
    let mut exit_code: Option<u32> = None;
    let isolation_mode: String;

    unsafe {
        // 1. Create strict Windows Job Object
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            let _ = fs::remove_dir_all(&sandbox_dir);
            return Err(format!("Job Object oluşturulamadı (err: {})", GetLastError()));
        }

        let mut ext_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        ext_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        ext_limits.BasicLimitInformation.ActiveProcessLimit = 6;
        ext_limits.ProcessMemoryLimit = 256 * 1024 * 1024; // 256 MB cap

        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &ext_limits as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );

        let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };

        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            &ui_limits as *const _ as *const _,
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        );

        // 2. Attempt Restricted Token + Low Integrity Level (Windows Home compatible!)
        let mut restricted_token: HANDLE = null_mut();
        let mut current_token: HANDLE = null_mut();
        let mut token_ready = false;

        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_PRIVILEGES,
            &mut current_token,
        ) != 0
        {
            if CreateRestrictedToken(
                current_token,
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted_token,
            ) != 0
            {
                // Lower token integrity to Low Integrity (S-1-16-4096)
                let low_sid_str = to_wide("S-1-16-4096");
                let mut low_sid = null_mut();
                if ConvertStringSidToSidW(low_sid_str.as_ptr(), &mut low_sid) != 0 {
                    let tml = TOKEN_MANDATORY_LABEL {
                        Label: SID_AND_ATTRIBUTES {
                            Sid: low_sid,
                            Attributes: SE_GROUP_INTEGRITY as u32,
                        },
                    };
                    if SetTokenInformation(
                        restricted_token,
                        TokenIntegrityLevel,
                        &tml as *const _ as *const _,
                        (size_of::<TOKEN_MANDATORY_LABEL>() + 64) as u32,
                    ) != 0
                    {
                        token_ready = true;
                    }
                    LocalFree(low_sid);
                }
            }
            CloseHandle(current_token);
        }

        // 3. Create inheritable stdout/stderr log file handle & launch suspended process
        let log_path = sandbox_dir.join(SANDBOX_STDOUT_LOG);
        let log_path_wide = to_wide(&log_path.to_string_lossy());
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let log_handle = CreateFileW(
            log_path_wide.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        let has_log_handle = !log_handle.is_null() && log_handle != INVALID_HANDLE_VALUE;

        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        if has_log_handle {
            si.dwFlags |= STARTF_USESTDHANDLES;
            si.hStdOutput = log_handle;
            si.hStdError = log_handle;
        }
        let inherit_handles = if has_log_handle { 1 } else { 0 };
        let mut pi: PROCESS_INFORMATION = zeroed();
        let creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;

        let launched = if token_ready {
            let ok = CreateProcessAsUserW(
                restricted_token,
                null(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                inherit_handles,
                creation_flags,
                null(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            );
            if ok != 0 {
                isolation_mode =
                    "Windows Home Kısıtlı Token (Low Integrity) + Job Object + İzole Klasör"
                        .to_string();
                true
            } else {
                // Fallback to Job Object only
                let ok2 = CreateProcessW(
                    null(),
                    cmd_wide.as_mut_ptr(),
                    null(),
                    null(),
                    inherit_handles,
                    creation_flags,
                    null(),
                    cwd_wide.as_ptr(),
                    &si,
                    &mut pi,
                );
                isolation_mode = "Windows Job Object (UI/RAM/Süreç Kısıtlı) + İzole Klasör".to_string();
                ok2 != 0
            }
        } else {
            let ok2 = CreateProcessW(
                null(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                inherit_handles,
                creation_flags,
                null(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            );
            isolation_mode = "Windows Job Object (UI/RAM/Süreç Kısıtlı) + İzole Klasör".to_string();
            ok2 != 0
        };

        if has_log_handle {
            CloseHandle(log_handle);
        }

        if !restricted_token.is_null() {
            CloseHandle(restricted_token);
        }

        if !launched {
            let err = GetLastError();
            CloseHandle(job);
            let _ = fs::remove_dir_all(&sandbox_dir);
            return Err(format!(
                "Sandbox içinde işlem başlatılamadı (Win32 hata kodu: {}). Dosya geçerli bir çalıştırılabilir değilse veya erişim engellendiyse oluşabilir.",
                err
            ));
        }

        // Assign to Job Object BEFORE resuming!
        AssignProcessToJobObject(job, pi.hProcess);
        spawned_map.insert(pi.dwProcessId, get_process_name(pi.dwProcessId));
        ResumeThread(pi.hThread);

        // 4. Monitor loop
        let max_duration = Duration::from_secs(timeout_secs.clamp(2, 20));
        let mut last_net_poll = Instant::now() - Duration::from_millis(300);
        loop {
            // Query all processes currently in the job
            let mut buf = vec![0u8; size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() + 32 * size_of::<usize>()];
            let mut ret_len: u32 = 0;
            if QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut ret_len,
            ) != 0
            {
                let list = &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST);
                let count = (list.NumberOfProcessIdsInList as usize).min(32);
                let pids_ptr = list.ProcessIdList.as_ptr();
                for i in 0..count {
                    let pid = *pids_ptr.add(i) as u32;
                    if pid != 0 && !spawned_map.contains_key(&pid) {
                        spawned_map.insert(pid, get_process_name(pid));
                    }
                }
            }

            // Periodically inspect active TCP/UDP connections for any sandboxed PID
            if last_net_poll.elapsed() >= Duration::from_millis(300) {
                collect_network_attempts(&spawned_map, &mut network_seen, &mut network_attempts);
                last_net_poll = Instant::now();
            }

            if WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0 {
                let mut code: u32 = 0;
                if GetExitCodeProcess(pi.hProcess, &mut code) != 0 {
                    exit_code = Some(code);
                }
                break;
            }

            if start_time.elapsed() >= max_duration {
                timed_out = true;
                break;
            }
        }

        // 5. Kill entire process tree inside the Job Object!
        TerminateJobObject(job, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
    }

    // Small pause to let OS release file handles
    std::thread::sleep(Duration::from_millis(150));

    // 6. Inspect filesystem changes inside isolated sandbox directory
    let final_files = snapshot_dir(&sandbox_dir);
    let mut created_files = Vec::new();
    let mut modified_files = Vec::new();

    for (name, (size, mtime)) in &final_files {
        if name.eq_ignore_ascii_case(SANDBOX_STDOUT_LOG) {
            continue;
        }
        match initial_files.get(name) {
            None => created_files.push(name.clone()),
            Some((old_size, old_mtime)) => {
                if old_size != size || old_mtime != mtime {
                    modified_files.push(name.clone());
                }
            }
        }
    }

    // Read captured stdout/stderr log (up to 4096 bytes) before cleanup
    let captured_output = {
        use std::io::Read;
        let log_path = sandbox_dir.join(SANDBOX_STDOUT_LOG);
        if let Ok(f) = fs::File::open(&log_path) {
            let mut buf = Vec::new();
            if f.take(4096).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                String::from_utf8_lossy(&buf).trim().to_string()
            } else {
                String::new()
            }
        } else {
            String::new()
        }
    };

    // Clean up isolated sandbox directory
    let _ = fs::remove_dir_all(&sandbox_dir);

    // 7. Behavioral Scoring
    let mut findings = Vec::new();
    let mut score: u32 = 0;

    let spawned_processes: Vec<SpawnedProcess> = spawned_map
        .into_iter()
        .map(|(pid, name)| SpawnedProcess { pid, name })
        .collect();

    let suspicious_children: HashSet<&str> = [
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "vssadmin.exe",
        "wmic.exe",
        "reg.exe",
        "schtasks.exe",
        "net.exe",
        "net1.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "bcdedit.exe",
    ]
    .into_iter()
    .collect();

    for proc_info in &spawned_processes {
        let lower = proc_info.name.to_lowercase();
        if suspicious_children.contains(lower.as_str()) {
            findings.push(DetectionFinding {
                category: "sandbox_behavior".to_string(),
                rule_name: "SuspiciousChildProcess".to_string(),
                description: format!("Şüpheli alt sistem aracı başlatıldı: {} (PID: {})", proc_info.name, proc_info.pid),
                score: 35,
            });
            score = score.saturating_add(35);
        }
    }

    if spawned_processes.len() >= 3 {
        findings.push(DetectionFinding {
            category: "sandbox_behavior".to_string(),
            rule_name: "MultipleProcessesSpawned".to_string(),
            description: format!("Çalışma sırasında {} farklı alt süreç oluşturuldu.", spawned_processes.len()),
            score: 20,
        });
        score = score.saturating_add(20);
    }

    for f in &created_files {
        let lower = f.to_lowercase();
        if lower.ends_with(".exe")
            || lower.ends_with(".dll")
            || lower.ends_with(".bat")
            || lower.ends_with(".ps1")
            || lower.ends_with(".vbs")
            || lower.ends_with(".scr")
        {
            findings.push(DetectionFinding {
                category: "sandbox_behavior".to_string(),
                rule_name: "ExecutablePayloadDropped".to_string(),
                description: format!("Sandbox içine yeni çalıştırılabilir/betik dosya bırakıldı: {}", f),
                score: 45,
            });
            score = score.saturating_add(45);
        }
    }

    if !network_attempts.is_empty() {
        let preview = network_attempts
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(DetectionFinding {
            category: "sandbox_network".to_string(),
            rule_name: "NetworkConnectionAttempt".to_string(),
            description: format!(
                "Sandbox içindeki süreç {} adet harici ağ bağlantısı denedi: {}",
                network_attempts.len(),
                preview
            ),
            score: 25,
        });
        score = score.saturating_add(25);
    }

    if timed_out {
        findings.push(DetectionFinding {
            category: "sandbox_info".to_string(),
            rule_name: "ExecutionTimedOut".to_string(),
            description: "Program belirlenen süre içinde kapanmadı; kalıcılık/arka plan davranışı nedeniyle otomatik sonlandırıldı.".to_string(),
            score: 10,
        });
        score = score.saturating_add(10);
    }

    let capped_score = score.min(100);
    let verdict = if capped_score >= 70 {
        ThreatLevel::Malicious
    } else if capped_score >= 30 {
        ThreatLevel::Suspicious
    } else {
        ThreatLevel::Clean
    };

    Ok(SandboxReport {
        run_id,
        target_path: target_path.to_string_lossy().to_string(),
        isolation_mode,
        duration_ms: start_time.elapsed().as_millis() as u64,
        timed_out,
        exit_code,
        spawned_processes,
        created_files,
        modified_files,
        network_attempts,
        captured_output,
        findings,
        score: capped_score,
        verdict,
        executed_at: Utc::now(),
    })
}

#[cfg(not(windows))]
pub fn run_in_sandbox(
    _data_dir: &Path,
    _target_path: &Path,
    _timeout_secs: u64,
) -> Result<SandboxReport, String> {
    Err("Windows Sandbox motoru yalnızca Windows üzerinde çalışır.".to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn sandbox_captures_stdout_and_cleans_up_temp_dir() {
        let test_root = std::env::temp_dir().join(format!("aegis_sandbox_v3_{}", Uuid::new_v4()));
        fs::create_dir_all(&test_root).expect("temp test dir should be created");

        let bat_path = test_root.join("echo_test.bat");
        fs::write(&bat_path, "@echo off\r\necho AEGIS_SANDBOX_OK\r\n")
            .expect("temp bat file should be written");

        let report = run_in_sandbox(&test_root, &bat_path, 5)
            .expect("sandbox execution of harmless bat should succeed");

        assert!(
            report.captured_output.contains("AEGIS_SANDBOX_OK"),
            "expected captured_output to contain AEGIS_SANDBOX_OK, got: {:?}",
            report.captured_output
        );
        assert!(
            !report
                .created_files
                .iter()
                .any(|f| f.eq_ignore_ascii_case(SANDBOX_STDOUT_LOG)),
            "_aegis_stdout.log should be excluded from created_files"
        );
        assert!(
            !test_root.join("sandbox").join(&report.run_id).exists(),
            "sandbox run temp directory should be cleaned up"
        );

        let _ = fs::remove_dir_all(&test_root);
        assert!(!test_root.exists(), "outer test temp dir should be removed");
    }
}
