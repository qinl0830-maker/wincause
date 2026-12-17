//! Local journal of executed fixes, so every change can be undone later with
//! `wincause fix --undo <id>`. Plain JSON lines; platform independent.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use diag_core::fix::{CommandLine, FixAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub time: DateTime<Utc>,
    pub action_id: String,
    pub title: String,
    pub executed: Vec<CommandLine>,
    pub undo: Vec<CommandLine>,
    pub requires_admin: bool,
    #[serde(default)]
    pub undone: bool,
}

pub fn journal_path(state_dir: &Path) -> PathBuf {
    state_dir.join("fix-journal.jsonl")
}

pub fn new_entry(action: &FixAction, time: DateTime<Utc>) -> JournalEntry {
    JournalEntry {
        id: format!("{}-{}", time.format("%Y%m%d%H%M%S"), action.id),
        time,
        action_id: action.id.clone(),
        title: action.title.en.clone(),
        executed: action
            .backup
            .iter()
            .chain(action.steps.iter())
            .cloned()
            .collect(),
        undo: action.undo.clone(),
        requires_admin: action.requires_admin,
        undone: false,
    }
}

pub fn append(path: &Path, entry: &JournalEntry) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(
        f,
        "{}",
        serde_json::to_string(entry).map_err(std::io::Error::other)?
    )
}

pub fn read_all(path: &Path) -> std::io::Result<Vec<JournalEntry>> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(std::io::BufReader::new(f)
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect())
}

/// Mark an entry as undone by appending an updated copy (append-only log; last copy wins).
pub fn mark_undone(path: &Path, entry: &JournalEntry) -> std::io::Result<()> {
    let mut e = entry.clone();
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
    fn journal_roundtrip_and_undo_marking() {
        let dir =
            std::env::temp_dir().join(format!("wincause-journal-test-{}", std::process::id()));
        let path = journal_path(&dir);
        let _ = std::fs::remove_file(&path);
        let fixes = suggest(&FixContext {
            wake_armed: vec!["HID-compliant mouse".into()],
            ..Default::default()
        });
        let t = DateTime::parse_from_rfc3339("2026-12-17T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let e = new_entry(&fixes[0], t);
        assert_eq!(e.id, "20261217120000-disable-wake-hid-compliant-mouse");
        append(&path, &e).unwrap();
        assert_eq!(current(&path).unwrap(), vec![e.clone()]);
        mark_undone(&path, &e).unwrap();
        let cur = current(&path).unwrap();
        assert_eq!(cur.len(), 1);
        assert!(cur[0].undone);
        assert_eq!(
            cur[0].undo[0].display(),
            r#"powercfg /deviceenablewake "HID-compliant mouse""#
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
