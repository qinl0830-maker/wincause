//! Hardware / OS facts from the registry and Win32 (no WMI, no admin needed).

use std::path::PathBuf;

use diag_core::{GpuInfo, SystemSummary};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegGetValueW, HKEY, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use super::{from_wide, WideString};

pub fn reg_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
    let sk = WideString::new(subkey);
    let v = WideString::new(value);
    let mut buf = vec![0u16; 1024];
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
    if rc != ERROR_SUCCESS {
        return None;
    }
    let s = from_wide(&buf[..(size as usize / 2).min(buf.len())])
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

pub fn reg_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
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
    (rc == ERROR_SUCCESS).then_some(data)
}

const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
const CPU0: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CRASH: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
const DISPLAY_CLASS: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";

pub fn crash_dump_enabled() -> Option<u32> {
    reg_dword(HKEY_LOCAL_MACHINE, CRASH, "CrashDumpEnabled")
}

pub fn minidump_dir() -> PathBuf {
    reg_string(HKEY_LOCAL_MACHINE, CRASH, "MinidumpDir")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            PathBuf::from(root).join("Minidump")
        })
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
    let gpus = (0..10)
        .filter_map(|i| {
            let key = format!(r"{DISPLAY_CLASS}\{i:04}");
            let name = reg_string(hk, &key, "DriverDesc")?;
            Some(GpuInfo {
                name,
                driver_version: reg_string(hk, &key, "DriverVersion"),
                driver_date: reg_string(hk, &key, "DriverDate"),
            })
        })
        .collect();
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
