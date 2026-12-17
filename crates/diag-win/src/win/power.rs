//! Power: sleep capabilities via `GetPwrCapabilities`, `powercfg` wrappers.

use std::path::Path;

use diag_core::power::powercfg::parse_available_sleep_states;
use diag_core::power::SleepCapabilities;
use diag_core::text::decode_text;
use windows::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};

use crate::{Result, WinError};

/// `SYSTEM_POWER_CAPABILITIES.AoAc` = "Always on, always connected" = Modern Standby.
/// When AoAc is present, also consults `powercfg /a` (best-effort) to learn whether
/// Modern Standby is Network Connected or Disconnected.
pub fn sleep_capabilities() -> Result<SleepCapabilities> {
    let mut caps = SYSTEM_POWER_CAPABILITIES::default();
    let ok = unsafe { GetPwrCapabilities(&mut caps) };
    if !ok {
        return Err(WinError::Api("GetPwrCapabilities failed".into()));
    }
    let s0_network_connected = if caps.AoAc {
        powercfg(&["/a"])
            .ok()
            .and_then(|txt| parse_available_sleep_states(&txt).s0_network_connected)
    } else {
        None
    };
    Ok(SleepCapabilities {
        s0_low_power_idle: caps.AoAc,
        s0_network_connected,
        s3: caps.SystemS3,
        hibernate: caps.SystemS4 && caps.HiberFilePresent,
        source: "GetPwrCapabilities".into(),
    })
}

pub fn powercfg(args: &[&str]) -> Result<String> {
    let exe = super::system32_exe("powercfg.exe");
    super::run(&exe, args)
}

/// Generate a SleepStudy report preferring structured `/xml` output and falling back
/// to HTML if `/xml` fails. Always removes the temporary output file after reading.
pub fn generate_sleepstudy(out: &Path, days: u32) -> Result<String> {
    if !super::is_elevated() {
        return Err(WinError::AccessDenied(
            "powercfg /sleepstudy requires administrator rights".into(),
        ));
    }
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let exe = super::system32_exe("powercfg.exe");
    let out_s = out.display().to_string();
    let days_s = days.clamp(1, 28).to_string();
    let xml_try = super::run(
        &exe,
        &[
            "/sleepstudy",
            "/xml",
            "/output",
            &out_s,
            "/duration",
            &days_s,
        ],
    );
    if xml_try.is_err() {
        super::run(
            &exe,
            &["/sleepstudy", "/output", &out_s, "/duration", &days_s],
        )?;
    }
    let read_res = std::fs::read(out);
    let _ = std::fs::remove_file(out);
    let bytes = read_res?;
    Ok(decode_text(&bytes))
}
