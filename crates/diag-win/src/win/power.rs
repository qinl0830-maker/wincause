//! Power: sleep capabilities via `GetPwrCapabilities`, `powercfg` wrappers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diag_core::power::powercfg::parse_available_sleep_states;
use diag_core::power::sleepstudy::parse_sleepstudy;
use diag_core::power::SleepCapabilities;
use diag_core::text::decode_text;
use windows::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};

use crate::{Result, WinError};

static SLEEPSTUDY_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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
    let exe = super::system32_exe("powercfg.exe")?;
    super::run(&exe, args)
}

/// Generate a SleepStudy report in a per-call private directory, preferring structured
/// `/xml` output and falling back to HTML if `/xml` fails or parses zero sessions.
/// Always cleans up the temporary directory via a Drop guard.
pub fn generate_sleepstudy(base_dir: &Path, days: u32) -> Result<String> {
    if !super::is_elevated() {
        return Err(WinError::AccessDenied(
            "powercfg /sleepstudy requires administrator rights".into(),
        ));
    }
    let parent = if base_dir.extension().is_some() {
        base_dir.parent().unwrap_or_else(|| Path::new("."))
    } else {
        base_dir
    };
    let seq = SLEEPSTUDY_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let run_dir = parent.join(format!(
        "wincause-sleepstudy-{}-{seq}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&run_dir)?;
    let _guard = TempDirGuard(run_dir.clone());

    let exe = super::system32_exe("powercfg.exe")?;
    let days_s = days.clamp(1, 28).to_string();

    let xml_path = run_dir.join("sleepstudy.xml");
    let xml_s = xml_path.display().to_string();
    let xml_ok = super::run(
        &exe,
        &[
            "/sleepstudy",
            "/xml",
            "/output",
            &xml_s,
            "/duration",
            &days_s,
        ],
    );
    if xml_ok.is_ok() {
        if let Ok(bytes) = std::fs::read(&xml_path) {
            let text = decode_text(&bytes);
            let parsed = parse_sleepstudy(&text);
            if !parsed.sessions.is_empty() {
                return Ok(text);
            }
        }
    }

    let html_path = run_dir.join("sleepstudy.html");
    let html_s = html_path.display().to_string();
    super::run(
        &exe,
        &["/sleepstudy", "/output", &html_s, "/duration", &days_s],
    )?;
    let bytes = std::fs::read(&html_path)?;
    Ok(decode_text(&bytes))
}
