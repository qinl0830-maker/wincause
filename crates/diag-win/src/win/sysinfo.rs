//! Hardware / OS facts from the registry and Win32 (no WMI, no admin needed).

use std::path::PathBuf;

use diag_core::fix::CrashDumpState;
use diag_core::{GpuInfo, SystemSummary};
use windows::core::PWSTR;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    ERROR_UNSUPPORTED_TYPE,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use super::{from_wide, system32_dir, WideString};

/// Read a registry string value, dynamically resizing the buffer on `ERROR_MORE_DATA`.
/// Distinguishes missing (`Ok(None)`) from errors (`Err`).
pub fn reg_string_checked(root: HKEY, subkey: &str, value: &str) -> Result<Option<String>, String> {
    let sk = WideString::new(subkey);
    let v = WideString::new(value);
    let mut buf = vec![0u16; 1024];
    for _ in 0..4 {
        let mut size = (buf.len() * 2) as u32;
        // RRF_RT_REG_SZ also accepts REG_EXPAND_SZ and expands it.
        let rc = unsafe {
            RegGetValueW(
                root,
                sk.pcwstr(),
                v.pcwstr(),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr() as *mut _),
                Some(&mut size),
            )
        };
        if rc == ERROR_MORE_DATA {
            let needed = ((size as usize).div_ceil(2) + 1).max(buf.len() * 2);
            if needed > 1_048_576 {
                return Err(format!("registry value {subkey}\\{value} exceeds 2 MiB"));
            }
            buf.resize(needed, 0);
            continue;
        }
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "RegGetValueW({subkey}\\{value}) failed with code {}",
                rc.0
            ));
        }
        let s = from_wide(&buf[..(size as usize / 2).min(buf.len())])
            .trim()
            .to_string();
        return Ok((!s.is_empty()).then_some(s));
    }
    Err(format!(
        "RegGetValueW({subkey}\\{value}) exceeded resize retries"
    ))
}

pub fn reg_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
    reg_string_checked(root, subkey, value).ok().flatten()
}

/// Read a `REG_DWORD` value while distinguishing Present, Missing (`ERROR_FILE_NOT_FOUND`),
/// and Error (access denied, wrong value type, or other Win32 failure).
pub fn reg_dword_state(root: HKEY, subkey: &str, value: &str) -> CrashDumpState {
    let sk = WideString::new(subkey);
    let v = WideString::new(value);
    let mut data = 0u32;
    let mut size = 4u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            sk.pcwstr(),
            v.pcwstr(),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut _),
            Some(&mut size),
        )
    };
    if rc == ERROR_SUCCESS {
        CrashDumpState::Present { value: data }
    } else if rc == ERROR_FILE_NOT_FOUND {
        CrashDumpState::Missing
    } else if rc == ERROR_UNSUPPORTED_TYPE {
        CrashDumpState::Unknown {
            reason: Some(format!("{value} is not a REG_DWORD value")),
        }
    } else {
        CrashDumpState::Unknown {
            reason: Some(format!("RegGetValueW({value}) failed with code {}", rc.0)),
        }
    }
}

pub fn reg_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
    match reg_dword_state(root, subkey, value) {
        CrashDumpState::Present { value } => Some(value),
        _ => None,
    }
}

const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
const CPU0: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CRASH: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
const DISPLAY_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";

pub fn crash_dump_state() -> CrashDumpState {
    reg_dword_state(HKEY_LOCAL_MACHINE, CRASH, "CrashDumpEnabled")
}

pub fn crash_dump_enabled() -> Option<u32> {
    reg_dword(HKEY_LOCAL_MACHINE, CRASH, "CrashDumpEnabled")
}

pub fn minidump_dir() -> PathBuf {
    if let Ok(Some(dir)) = reg_string_checked(HKEY_LOCAL_MACHINE, CRASH, "MinidumpDir") {
        return PathBuf::from(dir);
    }
    // Derive Windows directory from GetSystemDirectoryW (System32 parent) rather than
    // trusting the SystemRoot environment variable.
    let win_dir = system32_dir()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    win_dir.join("Minidump")
}

fn enumerate_gpus(hk: HKEY) -> Vec<GpuInfo> {
    let class_w = WideString::new(DISPLAY_CLASS);
    let mut hkey = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(hk, class_w.pcwstr(), Some(0), KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut subkeys: Vec<String> = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let er = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if er == ERROR_NO_MORE_ITEMS {
            break;
        }
        idx += 1;
        if er == ERROR_SUCCESS {
            let sub = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if sub.len() == 4 && sub.chars().all(|c| c.is_ascii_digit()) {
                subkeys.push(sub);
            }
        }
        if idx > 1024 {
            break;
        }
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    subkeys.sort();
    subkeys
        .into_iter()
        .filter_map(|sub| {
            let key = format!(r"{DISPLAY_CLASS}\{sub}");
            let name = reg_string(hk, &key, "DriverDesc")?;
            Some(GpuInfo {
                name,
                driver_version: reg_string(hk, &key, "DriverVersion"),
                driver_date: reg_string(hk, &key, "DriverDate"),
            })
        })
        .collect()
}

pub fn system_summary() -> SystemSummary {
    let hk = HKEY_LOCAL_MACHINE;
    let build = reg_string(hk, NT, "CurrentBuild");
    let ubr = reg_dword(hk, NT, "UBR");
    // ProductName still says "Windows 10" on Windows 11; fix it from the build number.
    let os_name = reg_string(hk, NT, "ProductName").map(|n| {
        match build.as_deref().and_then(|b| b.parse::<u32>().ok()) {
            Some(b) if b >= 22000 => n.replacen("Windows 10", "Windows 11", 1),
            _ => n,
        }
    });
    let gpus = enumerate_gpus(hk);
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let ram_gib = unsafe { GlobalMemoryStatusEx(&mut mem) }
        .ok()
        .map(|_| mem.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0));
    let baseboard = match (
        reg_string(hk, BIOS, "BaseBoardManufacturer"),
        reg_string(hk, BIOS, "BaseBoardProduct"),
    ) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };
    let dir = minidump_dir();
    let minidump_count = std::fs::read_dir(&dir).ok().map(|rd| {
        rd.filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .map(|x| x.eq_ignore_ascii_case("dmp"))
                    .unwrap_or(false)
            })
            .count()
    });
    SystemSummary {
        os_name,
        os_display_version: reg_string(hk, NT, "DisplayVersion"),
        os_build: build.map(|b| match ubr {
            Some(u) => format!("{b}.{u}"),
            None => b,
        }),
        cpu: reg_string(hk, CPU0, "ProcessorNameString"),
        gpus,
        ram_gib,
        system_manufacturer: reg_string(hk, BIOS, "SystemManufacturer"),
        system_product: reg_string(hk, BIOS, "SystemProductName"),
        baseboard,
        bios_vendor: reg_string(hk, BIOS, "BIOSVendor"),
        bios_version: reg_string(hk, BIOS, "BIOSVersion"),
        bios_date: reg_string(hk, BIOS, "BIOSReleaseDate"),
        is_admin: Some(super::is_elevated()),
        crash_dump_enabled: crash_dump_enabled(),
        minidump_count,
    }
}
