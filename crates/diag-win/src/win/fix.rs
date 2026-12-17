//! Execution of fixes that the user has explicitly confirmed in the CLI.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use diag_core::fix::{
    validate_command, validate_undo_command, CommandLine, CrashDumpState, FixAction, FixOperation,
};
use diag_core::power::powercfg::parse_wake_armed;

use super::{decode_oem, system32_dir, system32_exe};
use crate::journal::{self, JournalEntry, JournalLock, JournalStatus};
use crate::{CommandResult, FixOutcome, Result, WinError};

static ACL_CHECK_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Protected machine-wide admin state directory derived from the OS volume root
/// (`<SysDrive>\ProgramData\wincause`) instead of `%LOCALAPPDATA%` or untrusted env vars.
pub fn admin_state_dir() -> PathBuf {
    let root = system32_dir()
        .ok()
        .and_then(|p| p.ancestors().last().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\"));
    root.join("ProgramData").join("wincause")
}

fn reject_symlink(p: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(WinError::Api(format!(
                "refusing to use symlink/reparse point {}",
                p.display()
            )));
        }
    }
    Ok(())
}

/// Check an SDDL string produced by `icacls /save` to ensure no non-admin trustee has
/// write/modify/full/delete/take-ownership rights on the protected admin state directory.
pub(crate) fn sddl_has_untrusted_write_ace(sddl: &str) -> bool {
    let Some(dacl_start) = sddl.find("D:") else {
        return true;
    };
    let dacl = &sddl[dacl_start..];
    let mut rest = dacl;
    let mut saw_trusted_admin = false;
    while let Some(open) = rest.find('(') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find(')') else {
            return true;
        };
        let ace = &rest[..close];
        rest = &rest[close + 1..];
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() < 6 {
            continue;
        }
        let ace_type = parts[0];
        let rights = parts[2];
        let trustee = parts[5];
        // Deny ACEs do not grant write access.
        if !ace_type.eq_ignore_ascii_case("A") {
            continue;
        }
        let trusted_trustee = matches!(trustee, "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544");
        if trusted_trustee {
            saw_trusted_admin = true;
            continue;
        }
        // Any write/full/modify/delete/generic-write/all/hex-with-write-bit for a non-admin trustee is untrusted.
        let r_upper = rights.to_ascii_uppercase();
        let has_write_token = [
            "FA", "GA", "GW", "FW", "WD", "WO", "SD", "DC", "WP", "CC", "SW", "RPWP", "DCLCRPCR",
            "KA", "KW", "WDAC", "WO",
        ]
        .iter()
        .any(|tok| r_upper.contains(tok));
        let has_hex_write = r_upper
            .strip_prefix("0X")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .map(|mask| {
                // Write/delete/DAC/owner bits: FILE_WRITE_DATA(0x2) | FILE_APPEND_DATA(0x4)
                // | FILE_WRITE_EA(0x10) | FILE_DELETE_CHILD(0x40) | FILE_WRITE_ATTRIBUTES(0x100)
                // | DELETE(0x10000) | WRITE_DAC(0x40000) | WRITE_OWNER(0x80000)
                // | GENERIC_WRITE(0x40000000) | GENERIC_ALL(0x10000000)
                (mask & 0x500D_0156) != 0
            })
            .unwrap_or(false);
        if has_write_token || has_hex_write {
            return true;
        }
    }
    !saw_trusted_admin
}

/// Ensure the admin state directory exists, is not a symlink, and is writable only by
/// Administrators (`BA`) and SYSTEM (`SY`). If newly created, applies a restrictive DACL.
pub fn ensure_protected_admin_dir(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        reject_symlink(parent)?;
    }
    reject_symlink(dir)?;
    let icacls = system32_exe("icacls.exe")?;
    let existed = dir.exists();
    if !existed {
        std::fs::create_dir_all(dir)?;
        let dir_s = dir.display().to_string();
        let _ = super::run(&icacls, &[&dir_s, "/setowner", "*S-1-5-32-544"]);
        super::run(
            &icacls,
            &[
                &dir_s,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
        )?;
    }
    reject_symlink(&dir.join("backup"))?;
    reject_symlink(&journal::journal_path(dir))?;

    // Verify the live SDDL via `icacls /save` into a unique temp dir.
    let seq = ACL_CHECK_SEQ.fetch_add(1, Ordering::Relaxed);
    let check_dir = std::env::temp_dir().join(format!("wincause-acl-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&check_dir)?;
    let _guard = TempDirGuard(check_dir.clone());
    let sddl_file = check_dir.join("dir.sddl");
    let dir_s = dir.display().to_string();
    let sddl_s = sddl_file.display().to_string();
    super::run(&icacls, &[&dir_s, "/save", &sddl_s])?;
    let bytes = std::fs::read(&sddl_file)?;
    let sddl = diag_core::text::decode_text(&bytes);
    if sddl_has_untrusted_write_ace(&sddl) {
        return Err(WinError::Api(format!(
            "refusing to trust admin journal directory {} because non-administrators have write access; inspect or remove it before running elevated fixes",
            dir.display()
        )));
    }
    Ok(())
}

fn run_one(c: &CommandLine) -> Result<CommandResult> {
    validate_command(c).map_err(WinError::Api)?;
    let exe_name = format!("{}.exe", c.program.to_ascii_lowercase());
    let exe = system32_exe(&exe_name)?;
    let out = Command::new(&exe).args(&c.args).output()?;
    Ok(CommandResult {
        command: c.display(),
        success: out.status.success(),
        code: out.status.code(),
        output: format!(
            "{}{}",
            decode_oem(&out.stdout).trim(),
            decode_oem(&out.stderr).trim()
        ),
    })
}

pub fn run_all(cmds: &[CommandLine], requires_admin: bool) -> Result<Vec<CommandResult>> {
    if requires_admin && !super::is_elevated() {
        return Err(WinError::AccessDenied(
            "this action changes system settings".into(),
        ));
    }
    for c in cmds {
        validate_undo_command(c).map_err(WinError::Api)?;
    }
    let mut results = Vec::new();
    for c in cmds {
        let r = run_one(c)?;
        let ok = r.success;
        results.push(r);
        if !ok {
            break;
        }
    }
    Ok(results)
}

pub fn execute(action: &FixAction) -> Result<FixOutcome> {
    let op_orig = action.operation.clone().ok_or_else(|| {
        WinError::Api(format!(
            "fix {} has no typed operation; refusing to execute untrusted command list",
            action.id
        ))
    })?;
    if op_orig.requires_admin() && !super::is_elevated() {
        return Err(WinError::AccessDenied(format!(
            "fix {} changes system settings",
            action.id
        )));
    }

    let state = admin_state_dir();
    ensure_protected_admin_dir(&state)?;
    let _lock = JournalLock::acquire(&state)?;

    let backup_dir = state.join("backup");
    std::fs::create_dir_all(&backup_dir)?;
    reject_symlink(&backup_dir)?;

    let now = chrono::Utc::now();
    // Re-read and verify live pre-mutation state right before changing the system.
    let (op, pre_state, backup_path_opt) = match op_orig {
        FixOperation::EnableMinidump { previous, .. } => {
            let live = super::sysinfo::crash_dump_state();
            let live_prev = match &live {
                CrashDumpState::Present { value } => Some(*value),
                CrashDumpState::Missing => None,
                CrashDumpState::Unknown { reason } => {
                    return Err(WinError::Api(format!(
                        "cannot verify CrashDumpEnabled before modifying registry: {}",
                        reason.as_deref().unwrap_or("unknown read error")
                    )));
                }
            };
            if live_prev != previous {
                return Err(WinError::Api(format!(
                    "CrashDumpEnabled changed while awaiting confirmation (expected {:?}, live {:?}); re-run `wincause fix` to inspect current state",
                    previous, live_prev
                )));
            }
            let unique_name = format!(
                "CrashControl-{}-p{}.reg",
                now.format("%Y%m%d%H%M%S%3f"),
                std::process::id()
            );
            let bpath = backup_dir.join(&unique_name);
            if bpath.exists() {
                return Err(WinError::Api(format!(
                    "refusing to overwrite existing backup {}",
                    bpath.display()
                )));
            }
            reject_symlink(&bpath)?;
            let new_op = FixOperation::EnableMinidump {
                previous: live_prev,
                backup_file: bpath.display().to_string(),
            };
            let pre = match live_prev {
                Some(v) => format!("CrashDumpEnabled={v}"),
                None => "CrashDumpEnabled=<missing>".into(),
            };
            (new_op, pre, Some(bpath))
        }
        FixOperation::DisableDeviceWake { device } => {
            if device.contains('\u{FFFD}') {
                return Err(WinError::Api(
                    "refusing to modify device with replacement characters (encoding error)".into(),
                ));
            }
            let armed_raw = super::power::powercfg(&["/devicequery", "wake_armed"])?;
            let armed = parse_wake_armed(&armed_raw);
            if !armed.iter().any(|d| d == &device) {
                return Err(WinError::Api(format!(
                    "device {:?} is no longer listed in `powercfg /devicequery wake_armed`; aborting",
                    device
                )));
            }
            let pre = format!("wake_armed contains {device:?}");
            (FixOperation::DisableDeviceWake { device }, pre, None)
        }
    };

    let backup_cmds = op.backup_commands();
    let step_cmds = op.step_commands();
    let undo_cmds = op.undo_commands();
    for c in backup_cmds.iter().chain(&step_cmds) {
        validate_command(c).map_err(WinError::Api)?;
    }
    for c in &undo_cmds {
        validate_undo_command(c).map_err(WinError::Api)?;
    }

    let mut effective_action = action.clone();
    effective_action.operation = Some(op.clone());
    effective_action.backup = backup_cmds.clone();
    effective_action.steps = step_cmds.clone();
    effective_action.undo = undo_cmds;

    let mut results = Vec::new();
    // 1. Backups — abort before changing anything if backup fails or target exists.
    if let Some(bp) = &backup_path_opt {
        if bp.exists() {
            return Err(WinError::Api(format!(
                "refusing to overwrite existing backup {}",
                bp.display()
            )));
        }
    }
    for b in &backup_cmds {
        let r = run_one(b)?;
        let ok = r.success;
        results.push(r);
        if !ok {
            return Ok(FixOutcome {
                action_id: action.id.clone(),
                results,
                success: false,
                journal_id: None,
                journal_error: None,
            });
        }
    }

    // 2. Persist Pending transaction with complete pre-state + fsync BEFORE mutating system.
    let jpath = journal::journal_path(&state);
    let pending = journal::new_entry_with_status(
        &effective_action,
        now,
        JournalStatus::Pending,
        Some(pre_state),
        None,
    );
    journal::append(&jpath, &pending)?;

    // 3. Apply mutation.
    let mut success = true;
    for s in &step_cmds {
        let r = run_one(s)?;
        success &= r.success;
        results.push(r);
        if !success {
            break;
        }
    }

    // 4. Read post-state and durably record Applied or Failed.
    let post_state = match &op {
        FixOperation::EnableMinidump { .. } => match super::sysinfo::crash_dump_state() {
            CrashDumpState::Present { value } => Some(format!("CrashDumpEnabled={value}")),
            CrashDumpState::Missing => Some("CrashDumpEnabled=<missing>".into()),
            CrashDumpState::Unknown { reason } => Some(format!(
                "CrashDumpEnabled=<unknown: {}>",
                reason.unwrap_or_default()
            )),
        },
        FixOperation::DisableDeviceWake { device } => {
            super::power::powercfg(&["/devicequery", "wake_armed"])
                .ok()
                .map(|raw| {
                    let still = parse_wake_armed(&raw).iter().any(|d| d == device);
                    format!("wake_armed still contains {device:?}: {still}")
                })
        }
    };

    let mut final_entry = pending.clone();
    final_entry.status = if success {
        JournalStatus::Applied
    } else {
        JournalStatus::Failed
    };
    final_entry.post_state = post_state;

    let journal_error = match journal::append(&jpath, &final_entry) {
        Ok(()) => None,
        Err(e) => Some(format!(
            "mutation finished but updating journal status failed (pending entry {} is already persisted for recovery): {e}",
            pending.id
        )),
    };

    Ok(FixOutcome {
        action_id: action.id.clone(),
        results,
        success,
        journal_id: Some(pending.id),
        journal_error,
    })
}

/// Execute trusted undo for an entry in the protected admin journal.
pub fn undo_entry(entry_id: &str) -> Result<FixOutcome> {
    if !super::is_elevated() {
        return Err(WinError::AccessDenied(
            "undoing system changes requires administrator rights".into(),
        ));
    }
    let state = admin_state_dir();
    ensure_protected_admin_dir(&state)?;
    let _lock = JournalLock::acquire(&state)?;

    let jpath = journal::journal_path(&state);
    let entries = journal::current(&jpath)?;
    let entry: &JournalEntry = entries
        .iter()
        .find(|e| e.id == entry_id)
        .ok_or_else(|| WinError::NotFound(format!("journal entry {entry_id}")))?;
    if entry.undone || entry.status == JournalStatus::Undone {
        return Err(WinError::Api(format!(
            "journal entry {entry_id} is already undone"
        )));
    }
    let (cmds, req_admin) = journal::trusted_undo_plan(entry).map_err(WinError::Api)?;
    let results = run_all(&cmds, req_admin)?;
    let ok = results.iter().all(|r| r.success);
    let journal_error = if ok {
        journal::mark_undone(&jpath, entry)
            .err()
            .map(|e| format!("undo succeeded but recording undone status failed: {e}"))
    } else {
        None
    };
    Ok(FixOutcome {
        action_id: entry.action_id.clone(),
        results,
        success: ok,
        journal_id: Some(entry.id.clone()),
        journal_error,
    })
}

#[cfg(test)]
mod tests {
    use super::sddl_has_untrusted_write_ace;

    #[test]
    fn sddl_trust_validator_rejects_user_write_and_accepts_admin_only() {
        let safe = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)";
        assert!(!sddl_has_untrusted_write_ace(safe));

        // Standard ProgramData allows BU to create files/subdirs (DCLCRPCR) — must reject!
        let unsafe_pd =
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)";
        assert!(sddl_has_untrusted_write_ace(unsafe_pd));

        // Explicit user SID with full access — must reject!
        let unsafe_user = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)";
        assert!(sddl_has_untrusted_write_ace(unsafe_user));

        // Missing DACL — fail closed!
        assert!(sddl_has_untrusted_write_ace("O:BA"));
    }
}
