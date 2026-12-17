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

    /// Exactly what a user would type in `cmd.exe`, with Windows quoting and escaping.
    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            let needs_quote = a.is_empty()
                || a.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(c, '&' | '|' | '<' | '>' | '(' | ')' | '^' | '%' | '"' | ';')
                });
            if needs_quote {
                s.push('"');
                let mut backslashes = 0usize;
                for c in a.chars() {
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
                s.push_str(a);
            }
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FixAction {
    pub id: String,
    pub title: Text,
    pub why: Text,
    pub requires_admin: bool,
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
    /// `CrashDumpEnabled` value; `None` if unknown.
    pub crash_dump_enabled: Option<u32>,
    pub minidump_count: Option<usize>,
    /// A bug check was seen (Event 41 with a code, 1001, or a dump).
    pub bugcheck_seen: bool,
    pub wake_armed: Vec<String>,
    /// Directory for registry backups (already expanded).
    pub backup_dir: String,
    /// Timestamp string used in backup file names (deterministic in tests).
    pub stamp: String,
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

/// Validate that a [`CommandLine`] belongs strictly to wincause's safe fix/undo
/// allow-list (both program name and argument shape). Prevents journal tampering
/// from escalating privileges on `fix --undo`.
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
                    if path.to_ascii_lowercase().ends_with(".reg") && !path.contains("..") {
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

/// Build the list of applicable fixes.
pub fn suggest(ctx: &FixContext) -> Vec<FixAction> {
    let mut out = Vec::new();

    let dumps_off = ctx.crash_dump_enabled == Some(0);
    let crashes_without_dumps =
        ctx.bugcheck_seen && ctx.minidump_count == Some(0) && ctx.crash_dump_enabled != Some(3);
    if dumps_off || crashes_without_dumps {
        let backup_file = format!(
            "{}\\CrashControl-{}.reg",
            ctx.backup_dir.trim_end_matches('\\'),
            ctx.stamp
        );
        let undo = match ctx.crash_dump_enabled {
            Some(prev) => vec![CommandLine::new(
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
            // If CrashDumpEnabled was absent before the fix, delete only that value
            // instead of `reg import` (which would not remove it and could clobber
            // other CrashControl settings changed later).
            None => vec![CommandLine::new(
                "reg",
                &["delete", CRASH_CONTROL_KEY, "/v", "CrashDumpEnabled", "/f"],
            )],
        };
        out.push(FixAction {
            id: "enable-minidump".into(),
            title: Text::new("Enable small memory dumps (256 KB minidumps)", "开启小内存转储（256 KB 小型转储）"),
            why: Text::new(
                "Without a dump file the next blue screen cannot be traced to a driver.",
                "没有转储文件，下次蓝屏就无法定位到具体驱动。",
            ),
            requires_admin: true,
            backup: vec![CommandLine::new("reg", &["export", CRASH_CONTROL_KEY, &backup_file, "/y"])],
            steps: vec![CommandLine::new(
                "reg",
                &["add", CRASH_CONTROL_KEY, "/v", "CrashDumpEnabled", "/t", "REG_DWORD", "/d", "3", "/f"],
            )],
            undo,
            notes: Text::new(
                "Takes effect after a restart. Minidumps are written to %SystemRoot%\\Minidump and need a page file on the system drive.",
                "重启后生效。小型转储写入 %SystemRoot%\\Minidump，需要系统盘上存在页面文件。",
            ),
        });
    }

    let mut unique_devs: Vec<&String> = Vec::new();
    for dev in &ctx.wake_armed {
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
            requires_admin: true,
            backup: Vec::new(),
            steps: vec![CommandLine::new("powercfg", &["/devicedisablewake", dev])],
            undo: vec![CommandLine::new("powercfg", &["/deviceenablewake", dev])],
            notes: Text::new(
                "The device keeps working normally; it just can no longer wake the computer.",
                "设备本身可以正常使用，只是不能再唤醒电脑。",
            ),
        });
    }
    out
}
