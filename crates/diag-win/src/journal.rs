//! Local journal of executed fixes, so every change can be undone later with
//! `wincause fix --undo <id>`. Plain JSON lines; platform independent.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use diag_core::fix::{validate_undo_command, CommandLine, FixAction, FixOperation};
use serde::{Deserialize, Serialize};

static JOURNAL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Pending,
    #[default]
    Applied,
    Failed,
    Undone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub time: DateTime<Utc>,
    pub action_id: String,
    pub title: String,
    /// Typed operation + confirmed pre-mutation state used to derive trusted undo commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<FixOperation>,
    #[serde(default)]
    pub status: JournalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_state: Option<String>,
    pub executed: Vec<CommandLine>,
    /// Recorded for display/audit only; `--undo` never executes raw command strings from JSONL.
    pub undo: Vec<CommandLine>,
    pub requires_admin: bool,
    #[serde(default)]
    pub undone: bool,
}

pub fn journal_path(state_dir: &Path) -> PathBuf {
    state_dir.join("fix-journal.jsonl")
}

/// Exclusive lockfile guard to serialize apply/undo transactions on the same journal dir.
pub struct JournalLock(PathBuf);

impl JournalLock {
    pub fn acquire(state_dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let lock_path = state_dir.join("fix.lock");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        format!(
                            "another wincause fix/undo operation holds {}; wait or inspect for a stale lock",
                            lock_path.display()
                        ),
                    )
                } else {
                    e
                }
            })?;
        let _ = writeln!(f, "pid={}", std::process::id());
        let _ = f.sync_all();
        Ok(JournalLock(lock_path))
    }
}

impl Drop for JournalLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn new_entry(action: &FixAction, time: DateTime<Utc>) -> JournalEntry {
    new_entry_with_status(action, time, JournalStatus::Applied, None, None)
}

pub fn new_entry_with_status(
    action: &FixAction,
    time: DateTime<Utc>,
    status: JournalStatus,
    pre_state: Option<String>,
    post_state: Option<String>,
) -> JournalEntry {
    let seq = JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    JournalEntry {
        id: format!(
            "{}-p{pid}-s{seq}-{}",
            time.format("%Y%m%d%H%M%S%3f"),
            action.id
        ),
        time,
        action_id: action.id.clone(),
        title: action.title.en.clone(),
        operation: action.operation.clone(),
        status,
        pre_state,
        post_state,
        executed: action
            .backup
            .iter()
            .chain(action.steps.iter())
            .cloned()
            .collect(),
        undo: action.undo.clone(),
        requires_admin: action
            .operation
            .as_ref()
            .map(FixOperation::requires_admin)
            .unwrap_or(true),
        undone: status == JournalStatus::Undone,
    }
}

/// Derive trusted undo commands and privilege requirement strictly from the entry's typed
/// `FixOperation`. Refuses legacy or untrusted records lacking a typed operation, and
/// validates every derived command with `validate_undo_command`.
pub fn trusted_undo_plan(entry: &JournalEntry) -> Result<(Vec<CommandLine>, bool), String> {
    let op = entry.operation.as_ref().ok_or_else(|| {
        format!(
            "journal entry {} has no typed operation (legacy or untrusted format); refusing to execute raw journal commands automatically — inspect the backup and revert manually",
            entry.id
        )
    })?;
    let cmds = op.undo_commands();
    if cmds.is_empty() {
        return Err(format!(
            "journal entry {} produced no undo commands",
            entry.id
        ));
    }
    for c in &cmds {
        validate_undo_command(c)?;
    }
    Ok((cmds, op.requires_admin()))
}

pub fn append(path: &Path, entry: &JournalEntry) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to write journal through symlink {}",
                    path.display()
                ),
            ));
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(
        f,
        "{}",
        serde_json::to_string(entry).map_err(std::io::Error::other)?
    )?;
    f.flush()?;
    f.sync_all()
}

/// Read every entry strictly: invalid UTF-8 or malformed/truncated JSON lines fail loudly
/// instead of being silently dropped.
pub fn read_all(path: &Path) -> std::io::Result<Vec<JournalEntry>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let text = String::from_utf8(bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("journal {} contains invalid UTF-8: {e}", path.display()),
        )
    })?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut entry: JournalEntry = serde_json::from_str(trimmed).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "corrupt or truncated journal line {} in {}: {e}",
                    idx + 1,
                    path.display()
                ),
            )
        })?;
        if entry.undone {
            entry.status = JournalStatus::Undone;
        } else if entry.status == JournalStatus::Undone {
            entry.undone = true;
        }
        out.push(entry);
    }
    Ok(out)
}

/// Mark an entry as undone by appending an updated copy (append-only log; last copy wins).
pub fn mark_undone(path: &Path, entry: &JournalEntry) -> std::io::Result<()> {
    let mut e = entry.clone();
    e.status = JournalStatus::Undone;
    e.undone = true;
    append(path, &e)
}

/// Latest state of each entry.
pub fn current(path: &Path) -> std::io::Result<Vec<JournalEntry>> {
    let mut out: Vec<JournalEntry> = Vec::new();
    for e in read_all(path)? {
        match out.iter_mut().find(|x| x.id == e.id) {
            Some(slot) => *slot = e,
            None => out.push(e),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diag_core::fix::{suggest, FixContext};

    #[test]
    fn journal_roundtrip_uniqueness_and_strict_parsing() {
        let dir = std::env::temp_dir().join(format!(
            "wincause-journal-test-{}-{}",
            std::process::id(),
            JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let path = journal_path(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let fixes = suggest(&FixContext {
            wake_armed: vec!["HID-compliant mouse".into()],
            ..Default::default()
        });
        let t = DateTime::parse_from_rfc3339("2026-12-17T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let e1 = new_entry_with_status(&fixes[0], t, JournalStatus::Pending, None, None);
        let e2 = new_entry_with_status(&fixes[0], t, JournalStatus::Pending, None, None);
        assert_ne!(e1.id, e2.id, "same-second transactions must not collide");
        append(&path, &e1).unwrap();
        let mut applied = e1.clone();
        applied.status = JournalStatus::Applied;
        append(&path, &applied).unwrap();
        let cur = current(&path).unwrap();
        assert_eq!(cur.len(), 1);
        assert_eq!(cur[0].status, JournalStatus::Applied);

        let (undo_cmds, req_admin) = trusted_undo_plan(&cur[0]).unwrap();
        assert!(req_admin);
        assert_eq!(
            undo_cmds[0].display(),
            r#"powercfg /deviceenablewake "HID-compliant mouse""#
        );

        mark_undone(&path, &cur[0]).unwrap();
        let cur2 = current(&path).unwrap();
        assert_eq!(cur2.len(), 1);
        assert!(cur2[0].undone);
        assert_eq!(cur2[0].status, JournalStatus::Undone);

        // Corrupt/truncated line must fail loudly instead of silently dropping entries.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f, "{{\"id\":\"half-written\"").unwrap();
        assert!(read_all(&path).is_err());

        // Legacy entry without typed operation must be rejected for automatic undo.
        let mut legacy = e1.clone();
        legacy.operation = None;
        assert!(trusted_undo_plan(&legacy).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
