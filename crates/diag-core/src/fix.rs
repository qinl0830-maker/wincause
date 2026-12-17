//! Safe, reversible fix plans.
//!
//! A [`FixAction`] is pure data: the exact command lines that will run, a backup
//! step, and the undo command lines. diag-core never executes anything; the CLI
//! prints the plan, asks for explicit confirmation, and only then hands it to
//! `diag-win` for execution.

use serde::{Deserialize, Serialize};

use crate::text::Text;

pub const CRASH_CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandLine {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandLine {
    pub fn new(program: &str, args: &[&str]) -> Self {
        CommandLine {
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Display command for human review (NOT executed by a shell; `diag-win` runs the
    /// resolved System32 binary with discrete argv entries). Control characters are escaped
    /// so untrusted names cannot spoof terminal output.
    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            let sanitized: String = a
                .chars()
                .map(|c| {
                    if c.is_control() {
                        format!("\\x{:02x}", c as u32)
                    } else {
                        c.to_string()
                    }
                })
                .collect();
            let needs_quote = sanitized.is_empty()
                || sanitized.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(c, '&' | '|' | '<' | '>' | '(' | ')' | '^' | '%' | '"' | ';')
                });
            if needs_quote {
                s.push('"');
                let mut backslashes = 0usize;
                for c in sanitized.chars() {
                    if c == '\\' {
                        backslashes += 1;
                    } else if c == '"' {
                        for _ in 0..backslashes * 2 + 1 {
                            s.push('\\');
                        }
                        backslashes = 0;
                        s.push('"');
                    } else {
                        for _ in 0..backslashes {
                            s.push('\\');
                        }
                        backslashes = 0;
                        s.push(c);
                    }
                }
                for _ in 0..backslashes * 2 {
                    s.push('\\');
                }
                s.push('"');
            } else {
                s.push_str(&sanitized);
            }
        }
        s
    }
}

/// Confirmed state of `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl\CrashDumpEnabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CrashDumpState {
    /// Value exists as `REG_DWORD` with this numeric value.
    Present { value: u32 },
    /// Registry explicitly reported `ERROR_FILE_NOT_FOUND` (value absent).
    Missing,
    /// Reading failed (access denied, non-DWORD type, API error, or unknown offline).
    Unknown {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Typed, auditable representation of a fix operation. Trusted execution and `--undo`
/// derive exact commands and privilege requirements from this enum rather than executing
/// raw command arrays from a journal file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FixOperation {
    EnableMinidump {
        /// Confirmed pre-mutation `CrashDumpEnabled` DWORD (`None` ONLY when confirmed Missing).
        previous: Option<u32>,
        /// Unique backup `.reg` file inside the protected backup directory.
        backup_file: String,
    },
    DisableDeviceWake {
        /// Exact device name as returned by `powercfg /devicequery wake_armed`.
        device: String,
    },
}

impl FixOperation {
    /// Every supported fix modifies machine-wide settings and requires administrator rights.
    pub fn requires_admin(&self) -> bool {
        true
    }

    /// Trusted backup commands to run before mutation.
    pub fn backup_commands(&self) -> Vec<CommandLine> {
        match self {
            FixOperation::EnableMinidump { backup_file, .. } => vec![CommandLine::new(
                "reg",
                &["export", CRASH_CONTROL_KEY, backup_file, "/y"],
            )],
            FixOperation::DisableDeviceWake { .. } => Vec::new(),
        }
    }

    /// Trusted forward mutation commands.
    pub fn step_commands(&self) -> Vec<CommandLine> {
        match self {
            FixOperation::EnableMinidump { .. } => vec![CommandLine::new(
                "reg",
                &[
                    "add",
                    CRASH_CONTROL_KEY,
                    "/v",
                    "CrashDumpEnabled",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "3",
                    "/f",
                ],
            )],
            FixOperation::DisableDeviceWake { device } => {
                vec![CommandLine::new(
                    "powercfg",
                    &["/devicedisablewake", device],
                )]
            }
        }
    }

    /// Trusted inverse commands for `--undo`. Never includes `reg export` or `reg import`.
    pub fn undo_commands(&self) -> Vec<CommandLine> {
        match self {
            FixOperation::EnableMinidump {
                previous: Some(prev),
                ..
            } => vec![CommandLine::new(
                "reg",
                &[
                    "add",
                    CRASH_CONTROL_KEY,
                    "/v",
                    "CrashDumpEnabled",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &prev.to_string(),
                    "/f",
                ],
            )],
            FixOperation::EnableMinidump { previous: None, .. } => vec![CommandLine::new(
                "reg",
                &["delete", CRASH_CONTROL_KEY, "/v", "CrashDumpEnabled", "/f"],
            )],
            FixOperation::DisableDeviceWake { device } => {
                vec![CommandLine::new("powercfg", &["/deviceenablewake", device])]
            }
        }
    }

    /// Human-readable description of the state change for interactive confirmation.
    pub fn state_diff_summary(&self) -> (String, String) {
        match self {
            FixOperation::EnableMinidump { previous, .. } => {
                let before = match previous {
                    Some(v) => format!("CrashDumpEnabled = {v}"),
                    None => "CrashDumpEnabled = <missing>".into(),
                };
                (before, "CrashDumpEnabled = 3 (small memory dump)".into())
            }
            FixOperation::DisableDeviceWake { device } => (
                format!("wake_armed: \"{device}\" enabled"),
                format!("wake_armed: \"{device}\" disabled"),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FixAction {
    pub id: String,
    pub title: Text,
    pub why: Text,
    pub requires_admin: bool,
    /// Typed operation used by `diag-win` to verify pre-state and synthesize undo commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<FixOperation>,
    /// Commands that save the current state first.
    pub backup: Vec<CommandLine>,
    /// The change itself.
    pub steps: Vec<CommandLine>,
    /// How to revert the change.
    pub undo: Vec<CommandLine>,
    pub notes: Text,
}

/// What the fix generator needs to know about the machine.
#[derive(Debug, Clone, Default)]
pub struct FixContext {
    /// Legacy `CrashDumpEnabled` value; prefer `crash_dump_state` to distinguish Missing vs Error.
    pub crash_dump_enabled: Option<u32>,
    /// Explicit registry state of `CrashDumpEnabled` (Present / Missing / Unknown).
    pub crash_dump_state: Option<CrashDumpState>,
    pub minidump_count: Option<usize>,
    /// A bug check was seen (Event 41 with a code, 1001, or a dump).
    pub bugcheck_seen: bool,
    pub wake_armed: Vec<String>,
    /// Directory for registry backups (already expanded).
    pub backup_dir: String,
    /// Timestamp string used in backup file names (deterministic in tests).
    pub stamp: String,
}

impl FixContext {
    pub fn resolved_crash_dump_state(&self) -> CrashDumpState {
        if let Some(st) = &self.crash_dump_state {
            return st.clone();
        }
        match self.crash_dump_enabled {
            Some(value) => CrashDumpState::Present { value },
            None => CrashDumpState::Unknown { reason: None },
        }
    }
}

fn slug(s: &str) -> (String, bool) {
    let mut out = String::new();
    let mut lossy = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else {
            if !c.is_ascii() {
                lossy = true;
            }
            if !out.ends_with('-') {
                out.push('-');
            }
        }
    }
    let trimmed = out.trim_matches('-');
    let truncated = trimmed.len() > 40;
    (trimmed.chars().take(40).collect(), lossy || truncated)
}

fn fnv1a_24(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h & 0x00ff_ffff
}

fn is_safe_reg_backup_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || !trimmed.to_ascii_lowercase().ends_with(".reg")
        || trimmed.contains("..")
        || trimmed.starts_with(r"\\")
        || trimmed.contains(['/', '*', '?', '"', '<', '>', '|'])
    {
        return false;
    }
    let file_name = trimmed.rsplit('\\').next().unwrap_or(trimmed);
    let stem = file_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(file_name)
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "" | "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate that a [`CommandLine`] belongs strictly to wincause's safe fix/undo
/// allow-list (both program name and argument shape).
pub fn validate_command(c: &CommandLine) -> Result<(), String> {
    if c.args.iter().any(|a| a.contains(['\0', '\r', '\n'])) {
        return Err("command argument contains illegal control characters".into());
    }
    match c.program.to_ascii_lowercase().as_str() {
        "powercfg" => {
            if c.args.len() != 2 {
                return Err(format!(
                    "unexpected powercfg argument count: {}",
                    c.args.len()
                ));
            }
            let flag = c.args[0].to_ascii_lowercase();
            if flag != "/devicedisablewake" && flag != "/deviceenablewake" {
                return Err(format!("disallowed powercfg switch {:?}", c.args[0]));
            }
            if c.args[1].trim().is_empty() {
                return Err("empty device name for powercfg".into());
            }
            Ok(())
        }
        "reg" => {
            let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
            match a.as_slice() {
                [op, key, path, force]
                    if op.eq_ignore_ascii_case("export")
                        && key.eq_ignore_ascii_case(CRASH_CONTROL_KEY)
                        && force.eq_ignore_ascii_case("/y") =>
                {
                    if is_safe_reg_backup_path(path) {
                        Ok(())
                    } else {
                        Err(format!("disallowed reg export target {path:?}"))
                    }
                }
                [op, key, v_flag, v_name, t_flag, t_name, d_flag, val, f_flag]
                    if op.eq_ignore_ascii_case("add")
                        && key.eq_ignore_ascii_case(CRASH_CONTROL_KEY)
                        && v_flag.eq_ignore_ascii_case("/v")
                        && v_name.eq_ignore_ascii_case("CrashDumpEnabled")
                        && t_flag.eq_ignore_ascii_case("/t")
                        && t_name.eq_ignore_ascii_case("REG_DWORD")
                        && d_flag.eq_ignore_ascii_case("/d")
                        && f_flag.eq_ignore_ascii_case("/f")
                        && val.parse::<u32>().is_ok() =>
                {
                    Ok(())
                }
                [op, key, v_flag, v_name, f_flag]
                    if op.eq_ignore_ascii_case("delete")
                        && key.eq_ignore_ascii_case(CRASH_CONTROL_KEY)
                        && v_flag.eq_ignore_ascii_case("/v")
                        && v_name.eq_ignore_ascii_case("CrashDumpEnabled")
                        && f_flag.eq_ignore_ascii_case("/f") =>
                {
                    Ok(())
                }
                _ => Err(format!("disallowed reg command: {}", c.display())),
            }
        }
        other => Err(format!(
            "refusing to run non-allow-listed program {other:?}"
        )),
    }
}

/// Stricter validator for `--undo` commands: forbids `reg export`, `reg import`,
/// and forward-only mutations like `/devicedisablewake`.
pub fn validate_undo_command(c: &CommandLine) -> Result<(), String> {
    validate_command(c)?;
    match c.program.to_ascii_lowercase().as_str() {
        "powercfg" => {
            if c.args[0].eq_ignore_ascii_case("/deviceenablewake") {
                Ok(())
            } else {
                Err(format!(
                    "disallowed powercfg switch on undo: {:?}",
                    c.args[0]
                ))
            }
        }
        "reg" => {
            let op = c.args.first().map(String::as_str).unwrap_or("");
            if op.eq_ignore_ascii_case("add") || op.eq_ignore_ascii_case("delete") {
                Ok(())
            } else {
                Err(format!("disallowed reg operation on undo: {op:?}"))
            }
        }
        other => Err(format!("disallowed undo program {other:?}")),
    }
}

/// Build the list of applicable fixes.
pub fn suggest(ctx: &FixContext) -> Vec<FixAction> {
    let mut out = Vec::new();

    // Only suggest enabling small memory dumps when CrashDumpEnabled is explicitly
    // disabled (0), OR explicitly confirmed Missing (ERROR_FILE_NOT_FOUND) while a
    // bug check occurred with 0 minidumps. Never downgrade existing Kernel (2), Complete (1),
    // or Automatic (7) dump modes, and never suggest changes when the registry state is Unknown.
    let dump_state = ctx.resolved_crash_dump_state();
    let enable_prev = match dump_state {
        CrashDumpState::Present { value: 0 } => Some(Some(0u32)),
        CrashDumpState::Missing if ctx.bugcheck_seen && ctx.minidump_count == Some(0) => Some(None),
        _ => None,
    };

    if let Some(previous) = enable_prev {
        let backup_file = format!(
            "{}\\CrashControl-{}.reg",
            ctx.backup_dir.trim_end_matches('\\'),
            ctx.stamp
        );
        let op = FixOperation::EnableMinidump {
            previous,
            backup_file,
        };
        out.push(FixAction {
            id: "enable-minidump".into(),
            title: Text::new(
                "Enable small memory dumps (256 KB minidumps)",
                "开启小内存转储（256 KB 小型转储）",
            ),
            why: Text::new(
                "Without a dump file the next blue screen cannot be traced to a driver.",
                "没有转储文件，下次蓝屏就无法定位到具体驱动。",
            ),
            requires_admin: op.requires_admin(),
            backup: op.backup_commands(),
            steps: op.step_commands(),
            undo: op.undo_commands(),
            operation: Some(op),
            notes: Text::new(
                "Takes effect after a restart. Minidumps are written to %SystemRoot%\\Minidump and need a page file on the system drive.",
                "重启后生效。小型转储写入 %SystemRoot%\\Minidump，需要系统盘上存在页面文件。",
            ),
        });
    }

    let mut unique_devs: Vec<&String> = Vec::new();
    for dev in &ctx.wake_armed {
        // Refuse to synthesize fixes from lossy/garbled device names (U+FFFD).
        if dev.contains('\u{FFFD}') {
            continue;
        }
        if !unique_devs.iter().any(|d| d.as_str() == dev.as_str()) {
            unique_devs.push(dev);
        }
    }
    let slugs: Vec<(String, bool)> = unique_devs.iter().map(|d| slug(d)).collect();
    for (idx, dev) in unique_devs.iter().enumerate() {
        let (ref base, lossy) = slugs[idx];
        let collides = slugs.iter().filter(|(b, _)| b == base).count() > 1;
        let id = if base.is_empty() {
            format!("disable-wake-device-{:06x}", fnv1a_24(dev))
        } else if lossy || collides {
            format!("disable-wake-{base}-{:06x}", fnv1a_24(dev))
        } else {
            format!("disable-wake-{base}")
        };
        let op = FixOperation::DisableDeviceWake {
            device: (*dev).clone(),
        };
        out.push(FixAction {
            id,
            title: Text::new(
                format!("Stop \"{dev}\" from waking the PC"),
                format!("禁止“{dev}”唤醒电脑"),
            ),
            why: Text::new(
                "Devices allowed to wake the PC are a common cause of unexpected wake-ups.",
                "被允许唤醒电脑的设备是意外唤醒的常见原因。",
            ),
            requires_admin: op.requires_admin(),
            backup: op.backup_commands(),
            steps: op.step_commands(),
            undo: op.undo_commands(),
            operation: Some(op),
            notes: Text::new(
                "The device keeps working normally; it just can no longer wake the computer.",
                "设备本身可以正常使用，只是不能再唤醒电脑。",
            ),
        });
    }
    out
}
