use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
const MAX_REGION_BYTES: usize = 2 * 1024 * 1024; // 2 MB per region
#[cfg(windows)]
const MAX_PROCESS_BYTES: usize = 16 * 1024 * 1024; // 16 MB total per process
#[cfg(windows)]
const MAX_RULES_PER_REGION: usize = 5;
#[cfg(windows)]
const MAX_TOTAL_HITS: usize = 50;
#[cfg(windows)]
const YARA_REGION_TIMEOUT_MS: u64 = 150;

#[cfg(windows)]
const PROCESS_VM_READ: u32 = 0x0010;
#[cfg(windows)]
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

#[cfg(windows)]
const MEM_COMMIT: u32 = 0x1000;
#[cfg(windows)]
const MEM_PRIVATE: u32 = 0x20000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
const PAGE_GUARD: u32 = 0x100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHit {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub region_address: String,
    pub region_size: usize,
    pub matched_rules: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryScanReport {
    pub processes_scanned: usize,
    pub processes_skipped: usize,
    pub regions_scanned: usize,
    pub bytes_scanned: u64,
    pub duration_ms: u64,
    pub hits: Vec<MemoryHit>,
}

/// Returns `true` for PIDs that must never be memory-scanned:
/// - `0` (System Idle Process)
/// - `4` (Windows System kernel process)
/// - `current_pid` (AegisAV itself, which holds compiled YARA rules in RAM)
pub(crate) fn should_skip_pid(pid: u32, current_pid: u32) -> bool {
    pid == 0 || pid == 4 || pid == current_pid
}

/// Returns `true` only for committed private executable memory protections
/// (`PAGE_EXECUTE_READ`, `PAGE_EXECUTE_READWRITE`, `PAGE_EXECUTE_WRITECOPY`),
/// excluding `PAGE_GUARD` and `PAGE_NOACCESS`.
pub(crate) fn is_scannable_protection(protect: u32) -> bool {
    if protect == 0 || (protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0 {
        return false;
    }
    let base = protect & 0xFF;
    matches!(
        base,
        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(windows)]
mod win_mem {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    pub struct MemoryBasicInformation {
        pub base_address: *mut c_void,
        pub allocation_base: *mut c_void,
        pub allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        pub partition_id: u16,
        pub region_size: usize,
        pub state: u32,
        pub protect: u32,
        pub type_: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn VirtualQueryEx(
            h_process: HANDLE,
            lp_address: *const c_void,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;

        pub fn ReadProcessMemory(
            h_process: HANDLE,
            lp_base_address: *const c_void,
            lp_buffer: *mut c_void,
            n_size: usize,
            lp_number_of_bytes_read: *mut usize,
        ) -> i32;
    }

    pub struct HandleGuard(pub HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
}

/// Scans private committed executable RAM regions of running Windows processes
/// using compiled YARA-X rules to detect fileless malware, shellcode, and
/// reflective DLL injection.
#[cfg(windows)]
pub fn scan_running_processes_memory(
    yara_rules: Option<Arc<yara_x::Rules>>,
) -> MemoryScanReport {
    use core::ffi::c_void;
    use std::path::Path;
    use std::time::Duration;

    use windows_sys::Win32::System::ProcessStatus::EnumProcesses;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    };

    let started = Instant::now();
    let self_pid = std::process::id();

    let mut report = MemoryScanReport::default();

    // Enumerate all active PIDs.
    let mut pids: Vec<u32> = vec![0; 2048];
    let mut bytes_returned: u32 = 0;
    loop {
        let cb = (pids.len() * std::mem::size_of::<u32>()) as u32;
        let ok = unsafe { EnumProcesses(pids.as_mut_ptr(), cb, &mut bytes_returned) };
        if ok == 0 {
            report.duration_ms = started.elapsed().as_millis() as u64;
            return report;
        }
        let count = (bytes_returned as usize) / std::mem::size_of::<u32>();
        if count < pids.len() || pids.len() >= 32768 {
            pids.truncate(count);
            break;
        }
        pids.resize(pids.len() * 2, 0);
    }

    // Prepare a reusable YARA-X scanner with a 150ms per-region timeout.
    let mut yara_scanner = yara_rules.as_deref().map(|rules| {
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(Duration::from_millis(YARA_REGION_TIMEOUT_MS));
        scanner
    });

    let mut read_buf: Vec<u8> = Vec::new();
    let mut path_buf: Vec<u16> = vec![0; 1024];

    for pid in pids {
        if should_skip_pid(pid, self_pid) {
            continue;
        }

        let raw_handle =
            unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
        if raw_handle.is_null() {
            report.processes_skipped += 1;
            continue;
        }
        let handle = win_mem::HandleGuard(raw_handle);

        // Resolve full image path and display name.
        let mut path_len: u32 = path_buf.len() as u32;
        let process_path = unsafe {
            let ok = QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                path_buf.as_mut_ptr(),
                &mut path_len,
            );
            if ok != 0 && path_len > 0 {
                String::from_utf16_lossy(&path_buf[..path_len as usize])
            } else {
                String::new()
            }
        };

        let process_name = if !process_path.is_empty() {
            Path::new(&process_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("PID {}", pid))
        } else {
            format!("PID {}", pid)
        };

        let mut address: usize = 0;
        let mut process_bytes_read: usize = 0;
        let mbi_size = std::mem::size_of::<win_mem::MemoryBasicInformation>();

        loop {
            if process_bytes_read >= MAX_PROCESS_BYTES {
                break;
            }

            let mut mbi: win_mem::MemoryBasicInformation = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                win_mem::VirtualQueryEx(
                    handle.0,
                    address as *const c_void,
                    &mut mbi,
                    mbi_size,
                )
            };
            if ret == 0 || mbi.region_size == 0 {
                break;
            }

            let next_address = match (mbi.base_address as usize).checked_add(mbi.region_size) {
                Some(next) if next > address => next,
                _ => break,
            };

            if mbi.state == MEM_COMMIT
                && mbi.type_ == MEM_PRIVATE
                && is_scannable_protection(mbi.protect)
            {
                let remaining_budget = MAX_PROCESS_BYTES.saturating_sub(process_bytes_read);
                let to_read = mbi.region_size.min(MAX_REGION_BYTES).min(remaining_budget);

                if to_read > 0 {
                    read_buf.resize(to_read, 0);
                    let mut bytes_read: usize = 0;
                    let ok = unsafe {
                        win_mem::ReadProcessMemory(
                            handle.0,
                            mbi.base_address as *const c_void,
                            read_buf.as_mut_ptr() as *mut c_void,
                            to_read,
                            &mut bytes_read,
                        )
                    };

                    if ok != 0 && bytes_read > 0 {
                        let actual = bytes_read.min(to_read);
                        process_bytes_read += actual;
                        report.regions_scanned += 1;
                        report.bytes_scanned += actual as u64;

                        if report.hits.len() < MAX_TOTAL_HITS {
                            if let Some(ref mut scanner) = yara_scanner {
                                if let Ok(results) = scanner.scan(&read_buf[..actual]) {
                                    let matched_rules: Vec<String> = results
                                        .matching_rules()
                                        .take(MAX_RULES_PER_REGION)
                                        .map(|r| r.identifier().to_string())
                                        .collect();

                                    if !matched_rules.is_empty() {
                                        report.hits.push(MemoryHit {
                                            pid,
                                            process_name: process_name.clone(),
                                            process_path: process_path.clone(),
                                            region_address: format!(
                                                "0x{:016X}",
                                                mbi.base_address as usize
                                            ),
                                            region_size: mbi.region_size,
                                            matched_rules,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            address = next_address;
        }

        report.processes_scanned += 1;
    }

    report.duration_ms = started.elapsed().as_millis() as u64;
    report
}

#[cfg(not(windows))]
pub fn scan_running_processes_memory(
    _yara_rules: Option<Arc<yara_x::Rules>>,
) -> MemoryScanReport {
    let started = Instant::now();
    MemoryScanReport {
        duration_ms: started.elapsed().as_millis() as u64,
        ..MemoryScanReport::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_skip_pid_protects_system_and_self() {
        let current_pid = std::process::id();
        assert!(should_skip_pid(0, current_pid));
        assert!(should_skip_pid(4, current_pid));
        assert!(should_skip_pid(current_pid, current_pid));

        let other_pid = if current_pid == 1234 { 5678 } else { 1234 };
        assert!(!should_skip_pid(other_pid, current_pid));
    }

    #[test]
    fn test_is_scannable_protection_filters_executable_and_guard_flags() {
        assert!(is_scannable_protection(PAGE_EXECUTE_READWRITE));
        assert!(is_scannable_protection(PAGE_EXECUTE_READ));
        assert!(is_scannable_protection(PAGE_EXECUTE_WRITECOPY));

        assert!(!is_scannable_protection(PAGE_GUARD));
        assert!(!is_scannable_protection(
            PAGE_EXECUTE_READWRITE | PAGE_GUARD
        ));
        assert!(!is_scannable_protection(PAGE_NOACCESS));
        assert!(!is_scannable_protection(0x04)); // PAGE_READWRITE
        assert!(!is_scannable_protection(0));
    }
}
