//! # diag-win
//!
//! Windows-native collection and execution layer for wincause. Everything that
//! touches the OS lives here, behind `#[cfg(windows)]`. On other platforms the
//! same API exists and returns [`WinError::Unsupported`], so the CLI and the
//! workspace build and test everywhere.
//!
//! This crate gathers raw material (event XML, dump bytes, command text) and
//! hands it to `diag-core`, which does all interpretation.

use std::path::{Path, PathBuf};

use diag_core::fix::{CommandLine, CrashDumpState, FixAction};
use diag_core::power::SleepCapabilities;
use diag_core::redact::RedactionContext;
use diag_core::symbols::SymbolAnalysis;
use diag_core::{SystemSummary, WinEvent};
use serde::{Deserialize, Serialize};

pub mod journal;
#[cfg(windows)]
mod win;

#[derive(Debug, thiserror::Error)]
pub enum WinError {
    #[error("this feature needs Windows; use the offline options (--evtx, --dump, --sleepstudy ...) instead")]
    Unsupported,
    #[error(
        "access denied: {0}. Re-run wincause from an elevated (Run as administrator) terminal"
    )]
    AccessDenied(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("`{cmd}` failed (exit code {code:?}): {output}")]
    Command {
        cmd: String,
        code: Option<i32>,
        output: String,
    },
    #[error("Windows API error: {0}")]
    Api(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, WinError>;

/// True when compiled for Windows.
pub const fn is_supported() -> bool {
    cfg!(windows)
}

/// Options for the optional symbol (debug engine) analysis.
#[derive(Debug, Clone)]
pub struct SymbolOptions {
    /// Explicit opt-in for downloading PDBs from the Microsoft symbol server.
    pub allow_network: bool,
    /// Local symbol cache directory.
    pub cache_dir: PathBuf,
    /// Full symbol path override (e.g. an offline symbol store). Takes precedence.
    pub symbol_path: Option<String>,
    /// Explicit cdb.exe / dbgeng.dll location (else auto-detected).
    pub debugger: Option<PathBuf>,
    pub timeout_secs: u64,
}

impl SymbolOptions {
    /// Validate and resolve the debugger symbol path.
    ///
    /// When `allow_network == false`, refuses symbol server syntax (`srv*`, `symsrv*`,
    /// `cache*`, `*`), URLs (`http://`, `https://`, `ftp://`), and UNC paths (`\\`),
    /// returning a plain local directory path instead of `srv*<cache>`.
    pub fn effective_symbol_path(&self) -> Result<String> {
        if let Some(p) = &self.symbol_path {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                return Err(WinError::Api("symbol path must not be empty".into()));
            }
            if !self.allow_network {
                validate_offline_symbol_path(trimmed)?;
            }
            return Ok(trimmed.to_string());
        }
        if self.allow_network {
            Ok(format!(
                "srv*{}*https://msdl.microsoft.com/download/symbols",
                self.cache_dir.display()
            ))
        } else {
            let local = self.cache_dir.display().to_string();
            validate_offline_symbol_path(&local)?;
            Ok(local)
        }
    }
}

/// Reject any symbol-path entry that could initiate network or UNC I/O without `--symbols`.
pub fn validate_offline_symbol_path(path: &str) -> Result<()> {
    let segments: Vec<&str> = path
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return Err(WinError::Api("offline symbol path is empty".into()));
    }
    for seg in segments {
        let low = seg.to_ascii_lowercase();
        if seg.contains('*')
            || low.starts_with("srv")
            || low.starts_with("symsrv")
            || low.starts_with("cache")
            || low.starts_with("http://")
            || low.starts_with("https://")
            || low.starts_with("ftp://")
            || low.contains("://")
            || seg.starts_with(r"\\")
            || seg.starts_with("//")
        {
            return Err(WinError::Api(format!(
                "refusing remote/symbol-server path {seg:?} without explicit --symbols network opt-in"
            )));
        }
    }
    Ok(())
}

/// Result of running one command line of a fix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResult {
    pub command: String,
    pub success: bool,
    pub code: Option<i32>,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixOutcome {
    pub action_id: String,
    pub results: Vec<CommandResult>,
    pub success: bool,
    pub journal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_error: Option<String>,
}

/// Dump bytes read from disk together with real file size and truncation flag.
#[derive(Debug, Clone)]
pub struct DumpBytes {
    pub bytes: Vec<u8>,
    pub file_size: u64,
    pub truncated: bool,
}

// ---------------------------------------------------------------------------
// Public API — dispatches to the Windows implementation or reports Unsupported.
// ---------------------------------------------------------------------------

macro_rules! win_or_unsupported {
    ($e:expr) => {{
        #[cfg(windows)]
        {
            $e
        }
        #[cfg(not(windows))]
        {
            Err(WinError::Unsupported)
        }
    }};
}

/// Is the current process elevated (administrator)?
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        win::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True if the Windows UI language is Chinese.
pub fn ui_lang_is_chinese() -> bool {
    #[cfg(windows)]
    {
        win::ui_lang_is_chinese()
    }
    #[cfg(not(windows))]
    {
        std::env::var("LANG")
            .map(|l| l.to_ascii_lowercase().starts_with("zh"))
            .unwrap_or(false)
    }
}

/// Query the System and Application logs for the events diag-core understands,
/// limited to the last `window_days` days. Returns events plus non-fatal warnings.
pub fn query_events(window_days: u32) -> Result<(Vec<WinEvent>, Vec<String>)> {
    let _ = window_days;
    win_or_unsupported!(win::eventlog::query_events(window_days))
}

/// Best-effort hardware/OS summary (registry + memory status).
pub fn system_summary() -> Result<SystemSummary> {
    win_or_unsupported!(Ok(win::sysinfo::system_summary()))
}

/// `CrashControl\CrashDumpEnabled` as a typed state (Present / Missing / Unknown).
pub fn crash_dump_state() -> CrashDumpState {
    #[cfg(windows)]
    {
        win::sysinfo::crash_dump_state()
    }
    #[cfg(not(windows))]
    {
        CrashDumpState::Unknown {
            reason: Some("not running on Windows".into()),
        }
    }
}

/// `CrashControl\CrashDumpEnabled`.
pub fn crash_dump_setting() -> Option<u32> {
    #[cfg(windows)]
    {
        win::sysinfo::crash_dump_enabled()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Configured minidump directory (default `%SystemRoot%\Minidump`).
pub fn minidump_dir() -> Result<PathBuf> {
    win_or_unsupported!(Ok(win::sysinfo::minidump_dir()))
}

/// List `*.dmp` files in a directory, newest first. Distinguishes access denied.
pub fn list_dumps(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = std::fs::read_dir(dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            WinError::AccessDenied(format!("cannot list {}", dir.display()))
        }
        std::io::ErrorKind::NotFound => WinError::NotFound(dir.display().to_string()),
        _ => WinError::Io(e),
    })?;
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .map(|x| x.eq_ignore_ascii_case("dmp"))
                .unwrap_or(false)
        })
        .map(|p| {
            (
                std::fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH),
                p,
            )
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    Ok(files.into_iter().map(|(_, p)| p).collect())
}

/// Read a dump file, mapping permission errors to [`WinError::AccessDenied`].
///
/// At most [`MAX_DUMP_READ`] bytes are read: small memory dumps are 256 KiB–2 MiB,
/// and for full/automatic `MEMORY.DMP` files (often many GB) the offline tier only
/// needs `DUMP_HEADER64` at the start of the file.
pub fn read_dump(path: &Path) -> Result<Vec<u8>> {
    read_dump_meta(path).map(|d| d.bytes)
}

/// Read up to [`MAX_DUMP_READ`] bytes of a dump file and return true on-disk size.
pub fn read_dump_meta(path: &Path) -> Result<DumpBytes> {
    use std::io::Read;
    let map = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            WinError::AccessDenied(format!("cannot read {}", path.display()))
        }
        _ => WinError::Io(e),
    };
    let f = std::fs::File::open(path).map_err(map)?;
    let actual_size = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    f.take(MAX_DUMP_READ).read_to_end(&mut buf).map_err(map)?;
    let file_size = actual_size.max(buf.len() as u64);
    let truncated = file_size > buf.len() as u64;
    Ok(DumpBytes {
        bytes: buf,
        file_size,
        truncated,
    })
}

/// Upper bound for [`read_dump`] (32 MiB).
pub const MAX_DUMP_READ: u64 = 32 * 1024 * 1024;

/// Sleep capabilities from `GetPwrCapabilities` (language independent).
pub fn sleep_capabilities() -> Result<SleepCapabilities> {
    win_or_unsupported!(win::power::sleep_capabilities())
}

/// Run `powercfg` with arguments and return its (OEM-codepage-decoded) output.
pub fn powercfg(args: &[&str]) -> Result<String> {
    let _ = args;
    win_or_unsupported!(win::power::powercfg(args))
}

/// `powercfg /sleepstudy /output <file> /duration <days>` (needs administrator).
pub fn generate_sleepstudy(out: &Path, days: u32) -> Result<String> {
    let _ = (out, days);
    win_or_unsupported!(win::power::generate_sleepstudy(out, days))
}

/// Optional symbol analysis with the Microsoft debug engine (`!analyze -v`).
pub fn symbol_analysis(dump: &Path, opts: &SymbolOptions) -> Result<SymbolAnalysis> {
    let _ = (dump, opts);
    win_or_unsupported!(win::symbols::analyze(dump, opts))
}

/// Execute a fix that the user has ALREADY confirmed. Runs backup steps first and
/// aborts if any backup fails. Appends to the local journal for `fix --undo`.
pub fn execute_fix(action: &FixAction) -> Result<FixOutcome> {
    let _ = action;
    win_or_unsupported!(win::fix::execute(action))
}

/// Run trusted undo for a journal entry ID stored in the protected admin journal.
pub fn undo_fix_entry(entry_id: &str) -> Result<FixOutcome> {
    let _ = entry_id;
    win_or_unsupported!(win::fix::undo_entry(entry_id))
}

/// Run undo command lines (validated by `validate_undo_command`; already confirmed by the user).
pub fn execute_commands(cmds: &[CommandLine], requires_admin: bool) -> Result<Vec<CommandResult>> {
    let _ = (cmds, requires_admin);
    win_or_unsupported!(win::fix::run_all(cmds, requires_admin))
}

/// Protected machine-wide directory for admin fix journals and registry backups.
/// On Windows this lives under `%ProgramData%\wincause` (writable only by Admins/SYSTEM).
pub fn admin_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        win::fix::admin_state_dir()
    }
    #[cfg(not(windows))]
    {
        state_dir()
    }
}

/// Directory for per-user wincause state (symbol cache, non-admin files).
pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_STATE_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("wincause")
}

/// Decode an offline text file: respects UTF-8 / UTF-16 BOMs, tries strict UTF-8,
/// and on Windows falls back to the system OEM code page (e.g. CP936) before lossy UTF-8 (G2).
/// Returns `(decoded_text, had_lossy_replacement)`.
pub fn decode_text_file(bytes: &[u8]) -> (String, bool) {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
    {
        return diag_core::text::decode_text_checked(bytes);
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_string(), false);
    }
    #[cfg(windows)]
    {
        let decoded = win::decode_oem(bytes);
        let lossy = decoded.contains('\u{FFFD}');
        (decoded, lossy)
    }
    #[cfg(not(windows))]
    {
        diag_core::text::decode_text_checked(bytes)
    }
}

/// Redaction context from the current environment (user, computer, domain,
/// OneDrive org name, sensitive variables).
pub fn redaction_context() -> RedactionContext {
    RedactionContext::from_env(std::env::vars())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_symbol_path_rejects_remote_and_srv_syntax() {
        let base = SymbolOptions {
            allow_network: false,
            cache_dir: PathBuf::from(r"C:\Symbols\Cache"),
            symbol_path: None,
            debugger: None,
            timeout_secs: 30,
        };
        assert_eq!(
            base.effective_symbol_path().unwrap(),
            r"C:\Symbols\Cache",
            "offline default must be plain local dir, not srv*"
        );
        for bad in [
            "srv*C:\\cache*https://msdl.microsoft.com/download/symbols",
            "symsrv*symsrv.dll*C:\\cache",
            "cache*C:\\cache",
            "https://example.com/symbols",
            r"\\fileserver\symbols",
        ] {
            let mut o = base.clone();
            o.symbol_path = Some(bad.into());
            assert!(
                o.effective_symbol_path().is_err(),
                "S9: offline mode must reject {bad:?}"
            );
        }
        let mut net = base.clone();
        net.allow_network = true;
        assert!(net
            .effective_symbol_path()
            .unwrap()
            .starts_with("srv*C:\\Symbols\\Cache*https://msdl.microsoft.com"));
    }
}
