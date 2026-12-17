//! Optional symbol tier: Microsoft debug engine `!analyze -v`.
//!
//! Two paths, tried in order:
//! 1. `cdb.exe` from *Debugging Tools for Windows* (Windows SDK) — simplest and
//!    most robust: `cdb -z <dump> -y <sympath> -c "!analyze -v; q"`.
//! 2. `dbgeng.dll` loaded **dynamically** from the same SDK folder, driven
//!    through `IDebugClient`/`IDebugControl4`; output is captured with the
//!    debugger's own `.logopen /u` command. (The inbox `System32\dbgeng.dll` is not
//!    used: it ships without `symsrv.dll`, so it cannot fetch PDBs.)
//!
//! Network access to the Microsoft symbol server only happens when the user
//! passed `--symbols` (`SymbolOptions::allow_network`).
//!
//! UNVERIFIED on real hardware: the DbgEng path (`.logopen` capture) — the cdb
//! path is the default and is listed in `docs/VERIFY_ON_WINDOWS.md`.

use std::ffi::c_void;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use diag_core::symbols::{parse_analyze_output, SymbolAnalysis};
use windows::core::{Interface, GUID, HRESULT, PCSTR};
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    IDebugClient, IDebugClient4, IDebugControl, IDebugControl4, IDebugSymbols3,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
};

use super::{decode_oem, WideString};
use crate::{Result, SymbolOptions, WinError};

fn debugger_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(p) = std::env::var("WINCAUSE_DEBUGGERS_DIR") {
        dirs.push(PathBuf::from(p));
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(pf) = std::env::var(var) {
            dirs.push(PathBuf::from(pf).join(r"Windows Kits\10\Debuggers\x64"));
        }
    }
    dirs
}

fn find_in_dirs(file: &str) -> Option<PathBuf> {
    debugger_dirs()
        .into_iter()
        .map(|d| d.join(file))
        .find(|p| p.is_file())
}

fn find_on_path(file: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(file))
            .find(|p| p.is_file())
    })
}

pub fn analyze(dump: &Path, opts: &SymbolOptions) -> Result<SymbolAnalysis> {
    let sympath = opts.effective_symbol_path();
    std::fs::create_dir_all(&opts.cache_dir)?;

    // Respect an explicitly supplied --debugger path before auto-detection.
    if let Some(explicit) = &opts.debugger {
        if !explicit.is_file() {
            return Err(WinError::NotFound(explicit.display().to_string()));
        }
        let is_dll = explicit
            .extension()
            .map(|e| e.eq_ignore_ascii_case("dll"))
            .unwrap_or(false);
        return if is_dll {
            analyze_with_dbgeng(explicit, dump, &sympath, opts.timeout_secs)
        } else {
            analyze_with_cdb(explicit, dump, &sympath, opts.timeout_secs)
        };
    }

    if let Some(cdb) = find_in_dirs("cdb.exe").or_else(|| find_on_path("cdb.exe")) {
        return analyze_with_cdb(&cdb, dump, &sympath, opts.timeout_secs);
    }
    if let Some(dll) = find_in_dirs("dbgeng.dll") {
        return analyze_with_dbgeng(&dll, dump, &sympath, opts.timeout_secs);
    }
    Err(WinError::NotFound(
        "Debugging Tools for Windows (cdb.exe / dbgeng.dll). Install the 'Debugging Tools for Windows' feature of the \
         Windows SDK, or set WINCAUSE_DEBUGGERS_DIR"
            .into(),
    ))
}

fn analyze_with_cdb(
    cdb: &Path,
    dump: &Path,
    sympath: &str,
    timeout_secs: u64,
) -> Result<SymbolAnalysis> {
    let mut child = Command::new(cdb)
        .arg("-z")
        .arg(dump)
        .arg("-y")
        .arg(sympath)
        .arg("-c")
        .arg("!analyze -v; q")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = out_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = err_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let timeout = Duration::from_secs(timeout_secs.max(1));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(WinError::Command {
                    cmd: format!(
                        "{} -z {} -c \"!analyze -v; q\"",
                        cdb.display(),
                        dump.display()
                    ),
                    code: None,
                    output: format!("timed out after {}s", timeout.as_secs()),
                });
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let stdout_bytes = out_reader.join().unwrap_or_default();
    let stderr_bytes = err_reader.join().unwrap_or_default();
    let text = decode_oem(&stdout_bytes);
    let err_text = decode_oem(&stderr_bytes);

    if !text.contains("Bugcheck Analysis") && !text.contains("BUGCHECK_CODE") {
        let combined = if err_text.trim().is_empty() {
            text
        } else if text.trim().is_empty() {
            err_text
        } else {
            format!("{}\n{}", text.trim_end(), err_text.trim())
        };
        return Err(WinError::Command {
            cmd: format!(
                "{} -z {} -c \"!analyze -v; q\"",
                cdb.display(),
                dump.display()
            ),
            code: status.code(),
            output: combined
                .lines()
                .rev()
                .take(15)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n"),
        });
    }
    Ok(parse_analyze_output(&text, "cdb.exe"))
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

type DebugCreateFn = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

fn analyze_with_dbgeng(
    dll: &Path,
    dump: &Path,
    sympath: &str,
    timeout_secs: u64,
) -> Result<SymbolAnalysis> {
    let api = |what: &str, e: windows::core::Error| WinError::Api(format!("{what}: {e}"));
    unsafe {
        let wdll = WideString::new(&dll.display().to_string());
        let module = LoadLibraryExW(wdll.pcwstr(), None, LOAD_WITH_ALTERED_SEARCH_PATH)
            .map_err(|e| api("LoadLibraryExW(dbgeng.dll)", e))?;
        let proc = GetProcAddress(module, PCSTR(c"DebugCreate".as_ptr().cast()))
            .ok_or_else(|| WinError::Api("DebugCreate not exported".into()))?;
        let create: DebugCreateFn = std::mem::transmute(proc);
        let mut raw: *mut c_void = std::ptr::null_mut();
        create(&IDebugClient::IID, &mut raw)
            .ok()
            .map_err(|e| api("DebugCreate", e))?;
        let client = IDebugClient::from_raw(raw);
        let control: IDebugControl = client.cast().map_err(|e| api("IDebugControl", e))?;
        let control4: IDebugControl4 = client.cast().map_err(|e| api("IDebugControl4", e))?;
        let symbols: IDebugSymbols3 = client.cast().map_err(|e| api("IDebugSymbols3", e))?;

        let wsym = WideString::new(sympath);
        symbols
            .SetSymbolPathWide(wsym.pcwstr())
            .map_err(|e| api("SetSymbolPathWide", e))?;
        let wdump = WideString::new(&dump.display().to_string());
        let client4: IDebugClient4 = client.cast().map_err(|e| api("IDebugClient4", e))?;
        client4
            .OpenDumpFileWide(wdump.pcwstr(), 0)
            .map_err(|e| api("OpenDumpFileWide", e))?;

        let timeout_ms = (timeout_secs.max(1).min(u64::from(u32::MAX / 1000)) as u32) * 1000;
        control
            .WaitForEvent(0, timeout_ms)
            .map_err(|e| api("WaitForEvent", e))?;

        let log = std::env::temp_dir().join(format!("wincause-analyze-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let _guard = TempFileGuard(log.clone());

        // Use ExecuteWide so non-ASCII Windows %TEMP% paths (e.g. Chinese usernames) work reliably.
        let exec = |cmd: &str| -> Result<()> {
            let wcmd = WideString::new(cmd);
            // DEBUG_OUTCTL_THIS_CLIENT = 0, DEBUG_EXECUTE_DEFAULT = 0
            control4
                .ExecuteWide(0, wcmd.pcwstr(), 0)
                .map_err(|e| api(cmd, e))
        };
        let open_res = exec(&format!(".logopen /u \"{}\"", log.display()));
        let analyze_res = if open_res.is_ok() {
            exec("!analyze -v")
        } else {
            Ok(())
        };
        let _ = exec(".logclose");
        let _ = client.EndSession(0); // DEBUG_END_PASSIVE

        open_res?;
        analyze_res?;
        let bytes = std::fs::read(&log)?;
        let text = decode_log(&bytes);
        Ok(parse_analyze_output(&text, "dbgeng.dll"))
    }
}

/// `.logopen /u` writes UTF-16LE with a BOM.
fn decode_log(bytes: &[u8]) -> String {
    diag_core::text::decode_text(bytes)
}
