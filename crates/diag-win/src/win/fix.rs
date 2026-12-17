//! Execution of fixes that the user has explicitly confirmed in the CLI.

use std::process::Command;

use diag_core::fix::{validate_command, CommandLine, FixAction};

use super::{decode_oem, system32_exe};
use crate::journal;
use crate::{CommandResult, FixOutcome, Result, WinError};

fn run_one(c: &CommandLine) -> Result<CommandResult> {
    validate_command(c).map_err(WinError::Api)?;
    let exe_name = format!("{}.exe", c.program.to_ascii_lowercase());
    let exe = system32_exe(&exe_name);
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
    // Validate every command before running anything.
    for c in cmds {
        validate_command(c).map_err(WinError::Api)?;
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
    if action.requires_admin && !super::is_elevated() {
        return Err(WinError::AccessDenied(format!(
            "fix {} changes system settings",
            action.id
        )));
    }
    for c in action
        .backup
        .iter()
        .chain(action.steps.iter())
        .chain(action.undo.iter())
    {
        validate_command(c).map_err(WinError::Api)?;
    }
    let state = crate::state_dir();
    std::fs::create_dir_all(state.join("backup"))?;
    let mut results = Vec::new();
    // 1. Backups — abort before changing anything if one fails.
    for b in &action.backup {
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
    // 2. The change.
    let mut success = true;
    let mut any_step_succeeded = false;
    for s in &action.steps {
        let r = run_one(s)?;
        if r.success {
            any_step_succeeded = true;
        }
        success &= r.success;
        results.push(r);
        if !success {
            break;
        }
    }
    // 3. Journal only if at least one change step succeeded; never swallow write errors.
    let (journal_id, journal_error) = if any_step_succeeded {
        let entry = journal::new_entry(action, chrono::Utc::now());
        match journal::append(&journal::journal_path(&state), &entry) {
            Ok(()) => (Some(entry.id), None),
            Err(e) => (None, Some(e.to_string())),
        }
    } else {
        (None, None)
    };
    Ok(FixOutcome {
        action_id: action.id.clone(),
        results,
        success,
        journal_id,
        journal_error,
    })
}
