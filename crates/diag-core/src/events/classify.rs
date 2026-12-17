//! Turn raw events into typed incidents with plain-language one-line summaries.

use std::sync::LazyLock;

use regex::Regex;

use crate::dump::bugcheck;
use crate::model::*;
use crate::text::Text;

static BUGCHECK_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"0x([0-9A-Fa-f]{1,8})\s*\(\s*0x([0-9A-Fa-f]+)\s*,\s*0x([0-9A-Fa-f]+)\s*,\s*0x([0-9A-Fa-f]+)\s*,\s*0x([0-9A-Fa-f]+)\s*\)").unwrap()
});

fn hx(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or(0)
}

fn params_from(ev: &WinEvent, prefix: &str) -> [Hex64; 4] {
    let mut p = [Hex64(0); 4];
    for (i, slot) in p.iter_mut().enumerate() {
        *slot = Hex64(ev.get_u64(&format!("{prefix}{}", i + 1)).unwrap_or(0));
    }
    p
}

/// Validate and normalize an exception code to lowercase hex without `0x` (e.g. `c0000005`).
/// Rejects malformed/non-hex strings so untrusted text cannot piggyback on `ExceptionCode`.
pub fn parse_exception_code(code: &str) -> Option<String> {
    let raw = code.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        let low = hex.to_ascii_lowercase();
        if !low.is_empty() && low.len() <= 8 && low.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(low);
        }
        return None;
    }
    // Some locales/logs print NTSTATUS as a signed 32-bit decimal (e.g. `-1073741819`).
    if raw.starts_with('-') || (raw.chars().all(|c| c.is_ascii_digit()) && raw.len() > 8) {
        if let Ok(v) = raw.parse::<i64>() {
            return Some(format!("{:08x}", v as u32));
        }
        return None;
    }
    let low = raw.to_ascii_lowercase();
    if low.len() <= 8 && low.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(low)
    } else {
        None
    }
}

/// Normalize an exception code to lowercase hex without `0x` (e.g. `c0000005`).
pub fn norm_exception(code: &str) -> String {
    parse_exception_code(code).unwrap_or_default()
}

/// Validate a faulting offset (optional `0x` prefix + 1..=16 hex digits).
/// Returns `None` if malformed so arbitrary text cannot leak through `FaultingOffset`.
pub fn parse_fault_offset(offset: &str) -> Option<String> {
    let raw = offset.trim();
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if !hex.is_empty() && hex.len() <= 16 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("0x{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Classify one event. Returns `None` for events wincause does not model.
pub fn classify(ev: &WinEvent) -> Option<(IncidentKind, Severity, Text)> {
    let p = ev.provider.as_str();
    let id = ev.event_id;
    let is = |name: &str| p.eq_ignore_ascii_case(name);

    if is("Microsoft-Windows-Kernel-Power") {
        return match id {
            41 => {
                let code = ev.get_u64("BugcheckCode").unwrap_or(0) as u32;
                let pbt = ev.get_u64("PowerButtonTimestamp").unwrap_or(0);
                let interpretation = if code != 0 {
                    Kp41Interpretation::BugcheckRecorded
                } else if pbt != 0 {
                    Kp41Interpretation::PowerButtonHeld
                } else {
                    Kp41Interpretation::NoBugcheckPowerLossOrHang
                };
                let summary = match interpretation {
                    Kp41Interpretation::BugcheckRecorded => Text::new(
                        format!("Unexpected restart after a blue screen {}", bugcheck::label(code)),
                        format!("蓝屏后意外重启，蓝屏代码 {}", bugcheck::label(code)),
                    ),
                    Kp41Interpretation::PowerButtonHeld => Text::new(
                        "Unexpected restart: the power button was held down (forced shutdown after a freeze?)",
                        "意外重启：检测到长按电源键（可能是卡死后强制关机）",
                    ),
                    Kp41Interpretation::NoBugcheckPowerLossOrHang => Text::new(
                        "Unexpected restart with no blue screen recorded (power cut, PSU, overheating or hard freeze) – this is a result, not a cause",
                        "意外重启且没有记录蓝屏（断电、电源、过热或彻底死机）——这是结果，不是原因",
                    ),
                };
                Some((
                    IncidentKind::KernelPower41 {
                        bugcheck_code: code,
                        bugcheck_params: params_from(ev, "BugcheckParameter"),
                        power_button_timestamp: pbt,
                        sleep_in_progress: ev.get_u64("SleepInProgress").unwrap_or(0) as u32,
                        connected_standby_in_progress: ev
                            .get("ConnectedStandbyInProgress")
                            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                            .unwrap_or(false),
                        interpretation,
                    },
                    Severity::Critical,
                    summary,
                ))
            }
            42 => Some((
                IncidentKind::SleepEnter {
                    target_state: ev.get("TargetState").map(String::from),
                    reason: ev.get("Reason").map(String::from),
                },
                Severity::Info,
                Text::new("System entering sleep", "系统进入睡眠"),
            )),
            107 => Some((
                IncidentKind::ResumeFromSleep,
                Severity::Info,
                Text::new("System resumed from sleep", "系统从睡眠中恢复"),
            )),
            506 => Some((
                IncidentKind::ModernStandbyEnter {
                    reason: ev.get("Reason").map(String::from),
                },
                Severity::Info,
                Text::new("Entering Modern Standby", "进入现代待机"),
            )),
            507 => Some((
                IncidentKind::ModernStandbyExit {
                    reason: ev.get("Reason").map(String::from),
                },
                Severity::Info,
                Text::new("Exiting Modern Standby", "退出现代待机"),
            )),
            _ => None,
        };
    }

    if is("Microsoft-Windows-Power-Troubleshooter") && id == 1 {
        let raw_type = ev.get("WakeSourceType").map(String::from);
        let decoded_type = raw_type.as_deref().map(|t| match t.trim() {
            "0" => "Unknown".to_string(),
            "1" => "Power Button".to_string(),
            "4" => "Fixed Feature".to_string(),
            "5" => "Device".to_string(),
            "6" => "Wake Timer".to_string(),
            "7" => "ACPI".to_string(),
            other => other.to_string(),
        });
        let timer_owner = ev.get("WakeTimerOwner").map(String::from);
        let timer_context = ev.get("WakeTimerContext").map(String::from);
        let src = ev
            .get("WakeSourceText")
            .map(String::from)
            .or_else(|| timer_owner.as_ref().map(|o| format!("Wake Timer: {o}")))
            .or_else(|| {
                decoded_type
                    .as_ref()
                    .filter(|t| !t.eq_ignore_ascii_case("unknown"))
                    .cloned()
            });
        let s = src.clone().unwrap_or_else(|| "unknown".into());
        return Some((
            IncidentKind::Wake {
                source: src,
                sleep_time: ev.get("SleepTime").map(String::from),
                wake_time: ev.get("WakeTime").map(String::from),
                wake_source_type: decoded_type,
                wake_timer_owner: timer_owner,
                wake_timer_context: timer_context,
            },
            Severity::Info,
            Text::new(
                format!("Woke from sleep, wake source: {s}"),
                format!("从睡眠唤醒，唤醒源：{s}"),
            ),
        ));
    }

    if (is("Microsoft-Windows-WER-SystemErrorReporting") || is("BugCheck")) && id == 1001 {
        let text = ev.get_or_pos("param1", 0).unwrap_or_default();
        let (code, params) = match BUGCHECK_TEXT.captures(text) {
            Some(c) => (
                hx(&c[1]) as u32,
                [
                    Hex64(hx(&c[2])),
                    Hex64(hx(&c[3])),
                    Hex64(hx(&c[4])),
                    Hex64(hx(&c[5])),
                ],
            ),
            None => (0, [Hex64(0); 4]),
        };
        let dump = ev
            .get_or_pos("param2", 1)
            .map(String::from)
            .filter(|s| s.to_ascii_lowercase().ends_with(".dmp"));
        let live_dump = matches!(bugcheck::normalize(code), 0x117 | 0x141);
        return Some((
            IncidentKind::BugCheck {
                code,
                params,
                dump_file: dump,
                source: BugCheckSource::EventLog,
                culprit: None,
                symbol_module: None,
                live_dump,
            },
            if live_dump {
                Severity::Error
            } else {
                Severity::Critical
            },
            if live_dump {
                Text::new(
                    format!("Live kernel dump recorded {}", bugcheck::label(code)),
                    format!("记录到实时内核转储，代码 {}", bugcheck::label(code)),
                )
            } else {
                Text::new(
                    format!("Rebooted from a blue screen {}", bugcheck::label(code)),
                    format!("从蓝屏中重启，蓝屏代码 {}", bugcheck::label(code)),
                )
            },
        ));
    }

    if is("EventLog") && id == 6008 {
        let clean = |s: &str| {
            s.chars()
                .filter(|&c| c != '\u{200e}' && c != '\u{200f}')
                .collect::<String>()
                .trim()
                .to_string()
        };
        let reported_shutdown_time = match (ev.data_list.first(), ev.data_list.get(1)) {
            (Some(tm), Some(dt)) if !clean(tm).is_empty() && !clean(dt).is_empty() => {
                Some(format!("{} {}", clean(dt), clean(tm)))
            }
            _ => None,
        };
        let summary = match &reported_shutdown_time {
            Some(ts) => Text::new(
                format!("The previous shutdown was unexpected (reported at {ts})"),
                format!("上一次关机是意外关机（日志记录时间 {ts}）"),
            ),
            None => Text::new(
                "The previous shutdown was unexpected",
                "上一次关机是意外关机",
            ),
        };
        return Some((
            IncidentKind::DirtyShutdown {
                reported_shutdown_time,
            },
            Severity::Error,
            summary,
        ));
    }

    if is("Display") && id == 4101 {
        let drv = ev
            .data_list
            .iter()
            .find(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        return Some((
            IncidentKind::GpuTdr {
                driver: drv.clone(),
            },
            Severity::Error,
            Text::new(
                format!("Display driver {drv} stopped responding and recovered (TDR)"),
                format!("显卡驱动 {drv} 停止响应后已恢复（TDR 超时重置）"),
            ),
        ));
    }

    if is("Microsoft-Windows-WHEA-Logger") && matches!(id, 1 | 17 | 18 | 19 | 20 | 41 | 46 | 47) {
        // WHEA 1 and 41 also appear as informational logs (level 4 or 0); skip informational-only records.
        if matches!(id, 1 | 41) && (ev.level == 0 || ev.level >= 4) {
            return None;
        }
        // Only known fatal uncorrected WHEA IDs (18/20/46) or Critical-level records are fatal crash markers;
        // do not infer a reboot/crash from Error level alone on WHEA 1/41.
        let fatal = matches!(id, 18 | 20 | 46)
            || (matches!(id, 17 | 19 | 47) && ev.level <= 2 && ev.level != 0)
            || ev.level == 1;
        let src = ev
            .get("ErrorSource")
            .or_else(|| ev.get("Component"))
            .map(String::from);
        let sev = if fatal {
            Severity::Critical
        } else if ev.level == 2 {
            Severity::Error
        } else {
            Severity::Warning
        };
        let summary = if fatal {
            Text::new(
                format!("Uncorrected hardware error reported by WHEA (WHEA {id})"),
                format!("WHEA 报告了无法纠正的硬件错误（WHEA {id}）"),
            )
        } else if matches!(id, 1 | 41) {
            Text::new(
                format!("Hardware error record reported by WHEA (WHEA {id})"),
                format!("WHEA 报告了硬件错误记录（WHEA {id}）"),
            )
        } else {
            Text::new(
                format!("Corrected hardware error (WHEA {id}) – the hardware fixed it, but repeats point to instability"),
                format!("已纠正的硬件错误（WHEA {id}）——硬件已自行纠正，但频繁出现说明硬件不稳定"),
            )
        };
        return Some((
            IncidentKind::Whea {
                whea_id: id,
                fatal,
                error_source: src,
            },
            sev,
            summary,
        ));
    }

    if is("Microsoft-Windows-UserPnp") && (id == 20001 || id == 20003) {
        let device = ev
            .get("DeviceInstanceID")
            .or_else(|| ev.get("DeviceInstanceId"))
            .or_else(|| ev.get_or_pos("", 0))
            .map(String::from);
        let driver = ev
            .get("DriverName")
            .or_else(|| ev.get("DriverFileName"))
            .or_else(|| ev.get("ServiceName"))
            .or_else(|| ev.get_or_pos("", 1))
            .map(String::from);
        let version = ev.get("DriverVersion").map(String::from);
        let status_raw = if id == 20001 {
            ev.get("InstallStatus").or_else(|| ev.get("Status"))
        } else {
            ev.get("AddServiceStatus")
                .or_else(|| ev.get("InstallStatus"))
                .or_else(|| ev.get("Status"))
        };
        let status_val = status_raw.and_then(parse_u64_lenient).unwrap_or(0);
        let success = status_val == 0;
        let d = driver.clone().unwrap_or_else(|| "driver".into());
        let summary = if success {
            if id == 20003 {
                Text::new(
                    format!("Driver service added/configured: {d}"),
                    format!("已添加或配置驱动服务：{d}"),
                )
            } else {
                Text::new(
                    format!("Driver installed/updated: {d}"),
                    format!("安装或更新了驱动：{d}"),
                )
            }
        } else {
            Text::new(
                format!("Driver installation/service failed: {d} (status 0x{status_val:x})"),
                format!("驱动安装或服务配置失败：{d}（状态 0x{status_val:x}）"),
            )
        };
        return Some((
            IncidentKind::DriverChange {
                device,
                driver,
                version,
                success,
            },
            if success {
                Severity::Info
            } else {
                Severity::Warning
            },
            summary,
        ));
    }

    if is("Microsoft-Windows-WindowsUpdateClient") && (id == 19 || id == 20) {
        let title = ev
            .get("updateTitle")
            .unwrap_or("Windows update")
            .to_string();
        let ok = id == 19;
        return Some((
            IncidentKind::UpdateInstalled {
                title: title.clone(),
                success: ok,
            },
            if ok {
                Severity::Info
            } else {
                Severity::Warning
            },
            if ok {
                Text::new(
                    format!("Update installed: {title}"),
                    format!("已安装更新：{title}"),
                )
            } else {
                Text::new(
                    format!("Update failed: {title}"),
                    format!("更新安装失败：{title}"),
                )
            },
        ));
    }

    if is("Application Error") && id == 1000 {
        let app = ev.get_or_pos("AppName", 0).unwrap_or("unknown").to_string();
        let module = ev
            .get_or_pos("ModuleName", 3)
            .unwrap_or("unknown")
            .to_string();
        let exc = ev
            .get_or_pos("ExceptionCode", 6)
            .and_then(parse_exception_code);
        let fault_offset = ev
            .get_or_pos("FaultingOffset", 7)
            .and_then(parse_fault_offset);
        let summary = match &exc {
            Some(e) => Text::new(
                format!("{app} crashed in {module} (exception 0x{e})"),
                format!("{app} 崩溃，出错模块 {module}（异常 0x{e}）"),
            ),
            None => Text::new(
                format!("{app} crashed in {module}"),
                format!("{app} 崩溃，出错模块 {module}"),
            ),
        };
        return Some((
            IncidentKind::AppCrash {
                app_version: ev.get_or_pos("AppVersion", 1).map(String::from),
                module_version: ev.get_or_pos("ModuleVersion", 4).map(String::from),
                fault_offset,
                app_path: ev.get_or_pos("AppPath", 10).map(String::from),
                exception_code: exc,
                app: app.clone(),
                module: module.clone(),
            },
            Severity::Error,
            summary,
        ));
    }

    if is("Application Hang") && id == 1002 {
        let app = ev.get_or_pos("AppName", 0).unwrap_or("unknown").to_string();
        return Some((
            IncidentKind::AppHang { app: app.clone() },
            Severity::Warning,
            Text::new(
                format!("{app} stopped responding and was closed"),
                format!("{app} 停止响应并被关闭"),
            ),
        ));
    }

    if is("Windows Error Reporting") && id == 1001 {
        let event_name = ev
            .get_or_pos("EventName", 2)
            .unwrap_or("unknown")
            .to_string();
        let p1 = ev.get_or_pos("P1", 5).map(String::from);
        let sev = if event_name.eq_ignore_ascii_case("LiveKernelEvent")
            || event_name.eq_ignore_ascii_case("BlueScreen")
        {
            Severity::Warning
        } else {
            Severity::Info
        };
        let pp = p1.clone().unwrap_or_default();
        return Some((
            IncidentKind::WerReport {
                event_name: event_name.clone(),
                p1,
            },
            sev,
            Text::new(
                format!("Error report {event_name} ({pp})"),
                format!("错误报告 {event_name}（{pp}）"),
            ),
        ));
    }

    None
}
