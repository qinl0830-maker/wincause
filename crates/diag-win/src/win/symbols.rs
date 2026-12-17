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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use diag_core::symbols::{parse_analyze_output, SymbolAnalysis};
use windows::core::{Interface, GUID, HRESULT, PCSTR};
use windows::Win32::Foundation::{FreeLibrary, HMODULE, S_OK};
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    IDebugClient, IDebugClient4, IDebugControl, IDebugControl4, IDebugSymbols3,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
};

use super::{decode_oem, system32_dir, WideString};
use crate::{Result, SymbolOptions, WinError};

static SYM_SEQ: AtomicU64 = AtomicU64::new(1);

fn trusted_program_files_roots() -> Vec<PathBuf> {
    let sys_drive = system32_dir()
        .ok()
        .and_then(|p| p.ancestors().last().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\"));
    vec![
        sys_drive.join("Program Files (x86)"),
        sys_drive.join("Program Files"),
    ]
}

fn is_under_trusted_program_files(p: &Path) -> bool {
    let Ok(canon) = std::fs::canonicalize(p) else {
        return false;
    };
    let canon_low = canon.to_string_lossy().to_ascii_lowercase();
    trusted_program_files_roots().into_iter().any(|root| {
        if let Ok(r) = std::fs::canonicalize(&root) {
            let rl = r.to_string_lossy().to_ascii_lowercase();
            canon_low.starts_with(&rl)
        } else {
            false
        }
    })
}

fn debugger_dirs(elevated: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if elevated {
        // When running as administrator, never trust user-controlled WINCAUSE_DEBUGGERS_DIR or PATH.
        for pf in trusted_program_files_roots() {
            dirs.push(pf.join(r"Windows Kits\10\Debuggers\x64"));
        }
    } else {
        if let Ok(p) = std::env::var("WINCAUSE_DEBUGGERS_DIR") {
            dirs.push(PathBuf::from(p));
        }
        for var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Ok(pf) = std::env::var(var) {
                dirs.push(PathBuf::from(pf).join(r"Windows Kits\10\Debuggers\x64"));
            }
        }
    }
    dirs
}

fn find_in_dirs(file: &str, elevated: bool) -> Option<PathBuf> {
    debugger_dirs(elevated)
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

fn verify_debugger_path(p: &Path, elevated: bool) -> Result<PathBuf> {
    if !p.is_file() {
        return Err(WinError::NotFound(p.display().to_string()));
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(WinError::Api(format!(
                "refusing symlinked debugger binary {}",
                p.display()
            )));
        }
    }
    let canon = std::fs::canonicalize(p)?;
    if elevated && !is_under_trusted_program_files(&canon) {
        return Err(WinError::Api(format!(
            "refusing debugger outside protected Program Files while running elevated: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

pub fn analyze(dump: &Path, opts: &SymbolOptions) -> Result<SymbolAnalysis> {
    let sympath = opts.effective_symbol_path()?;
    std::fs::create_dir_all(&opts.cache_dir)?;
    let elevated = super::is_elevated();

    // Respect an explicitly supplied --debugger path before auto-detection.
    if let Some(explicit) = &opts.debugger {
        let verified = verify_debugger_path(explicit, elevated)?;
        let is_dll = verified
            .extension()
            .map(|e| e.eq_ignore_ascii_case("dll"))
            .unwrap_or(false);
        return if is_dll {
            analyze_with_dbgeng(&verified, dump, &sympath, opts.timeout_secs)
        } else {
            analyze_with_cli_debugger(&verified, dump, &sympath, opts.timeout_secs)
        };
    }

    // Auto-discovery order (with fallback within the same authorized symbol mode):
    // 1. kd.exe / cdb.exe in trusted dirs (plus PATH when non-elevated)
    // 2. dbgeng.dll in trusted dirs
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
    for exe in ["kd.exe", "cdb.exe"] {
        if let Some(p) =
            find_in_dirs(exe, elevated).or_else(|| (!elevated).then(|| find_on_path(exe)).flatten())
        {
            if let Ok(v) = verify_debugger_path(&p, elevated) {
                if !candidates.iter().any(|(c, _)| c == &v) {
                    candidates.push((v, false));
                }
            }
        }
    }
    if let Some(dll) = find_in_dirs("dbgeng.dll", elevated) {
        if let Ok(v) = verify_debugger_path(&dll, elevated) {
            candidates.push((v, true));
        }
    }

    if candidates.is_empty() {
        return Err(WinError::NotFound(if elevated {
            "Debugging Tools for Windows (kd.exe / cdb.exe / dbgeng.dll) under Program Files\\Windows Kits\\10\\Debuggers\\x64. When running elevated, PATH and WINCAUSE_DEBUGGERS_DIR are ignored for security.".into()
        } else {
            "Debugging Tools for Windows (kd.exe / cdb.exe / dbgeng.dll). Install the 'Debugging Tools for Windows' feature of the Windows SDK, or set WINCAUSE_DEBUGGERS_DIR".into()
        }));
    }

    let mut last_err = None;
    for (path, is_dll) in candidates {
        let res = if is_dll {
            analyze_with_dbgeng(&path, dump, &sympath, opts.timeout_secs)
        } else {
            analyze_with_cli_debugger(&path, dump, &sympath, opts.timeout_secs)
        };
        match res {
            Ok(a) => return Ok(a),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| WinError::Api("symbol analysis failed".into())))
}

fn has_valid_analyze_output(text: &str) -> bool {
    text.contains("Bugcheck Analysis") || text.contains("BUGCHECK_CODE")
}

fn analyze_with_cli_debugger(
    exe: &Path,
    dump: &Path,
    sympath: &str,
    timeout_secs: u64,
) -> Result<SymbolAnalysis> {
    let engine_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cdb.exe")
        .to_string();
    let mut child = Command::new(exe)
        .env_remove("_NT_SYMBOL_PATH")
        .env_remove("_NT_ALT_SYMBOL_PATH")
        .env_remove("_NT_SYMBOL_PROXY")
        .env_remove("DBGHELP_DBGOUT")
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
                        exe.display(),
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

    if !status.success() || !has_valid_analyze_output(&text) {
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
                exe.display(),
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
    Ok(parse_analyze_output(&text, &engine_name))
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct LibraryGuard(HMODULE);
impl Drop for LibraryGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

struct SessionGuard<'a>(&'a IDebugClient);
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.EndSession(0); // DEBUG_END_PASSIVE
        }
    }
}

type DebugCreateFn = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

fn analyze_with_dbgeng(
    dll: &Path,
    dump: &Path,
    sympath: &str,
    timeout_secs: u64,
) -> Result<SymbolAnalysis> {
    let dll_abs = std::fs::canonicalize(dll)?;
    let dump_abs = std::fs::canonicalize(dump)?;
    let sympath_owned = sympath.to_string();
    let total_timeout = Duration::from_secs(timeout_secs.max(1));

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = analyze_with_dbgeng_inner(&dll_abs, &dump_abs, &sympath_owned, timeout_secs);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(total_timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(WinError::Api(format!(
            "dbgeng.dll analysis timed out after {}s",
            total_timeout.as_secs()
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(WinError::Api(
            "dbgeng.dll worker thread terminated unexpectedly".into(),
        )),
    }
}

fn analyze_with_dbgeng_inner(
    dll_abs: &Path,
    dump_abs: &Path,
    sympath: &str,
    timeout_secs: u64,
) -> Result<SymbolAnalysis> {
    let api = |what: &str, e: windows::core::Error| WinError::Api(format!("{what}: {e}"));
    // Strip extended `\\?\` prefix if canonicalize added one, since older dbgeng builds
    // expect standard absolute paths when resolving sibling DLLs via LOAD_WITH_ALTERED_SEARCH_PATH.
    let clean_path = |p: &Path| {
        let s = p.display().to_string();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let dll_str = clean_path(dll_abs);
    let dump_str = clean_path(dump_abs);

    let seq = SYM_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let run_dir = std::env::temp_dir().join(format!(
        "wincause-dbgeng-{}-{seq}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&run_dir)?;
    let _dir_guard = TempDirGuard(run_dir.clone());
    let log = run_dir.join("analyze.log");

    unsafe {
        let wdll = WideString::new(&dll_str);
        // `dll_str` is guaranteed absolute from canonicalize, avoiding UB with LOAD_WITH_ALTERED_SEARCH_PATH.
        let module = LoadLibraryExW(wdll.pcwstr(), None, LOAD_WITH_ALTERED_SEARCH_PATH)
            .map_err(|e| api("LoadLibraryExW(dbgeng.dll)", e))?;
        let _lib_guard = LibraryGuard(module);

        let proc = GetProcAddress(module, PCSTR(c"DebugCreate".as_ptr().cast()))
            .ok_or_else(|| WinError::Api("DebugCreate not exported".into()))?;
        let create: DebugCreateFn = std::mem::transmute(proc);
        let mut raw: *mut c_void = std::ptr::null_mut();
        create(&IDebugClient::IID, &mut raw)
            .ok()
            .map_err(|e| api("DebugCreate", e))?;
        let client = IDebugClient::from_raw(raw);
        let _session_guard = SessionGuard(&client);

        let control: IDebugControl = client.cast().map_err(|e| api("IDebugControl", e))?;
        let control4: IDebugControl4 = client.cast().map_err(|e| api("IDebugControl4", e))?;
        let symbols: IDebugSymbols3 = client.cast().map_err(|e| api("IDebugSymbols3", e))?;

        let wsym = WideString::new(sympath);
        symbols
            .SetSymbolPathWide(wsym.pcwstr())
            .map_err(|e| api("SetSymbolPathWide", e))?;
        let wdump = WideString::new(&dump_str);
        let client4: IDebugClient4 = client.cast().map_err(|e| api("IDebugClient4", e))?;
        client4
            .OpenDumpFileWide(wdump.pcwstr(), 0)
            .map_err(|e| api("OpenDumpFileWide", e))?;

        let timeout_ms = (timeout_secs.max(1).min(u64::from(u32::MAX / 1000)) as u32) * 1000;
        // Call raw WaitForEvent vtable entry so S_FALSE (timeout) is NOT mapped to Ok(()) by HRESULT::ok().
        let hr: HRESULT = (control.vtable().WaitForEvent)(control.as_raw(), 0, timeout_ms);
        if hr != S_OK {
            return Err(WinError::Api(format!(
                "WaitForEvent did not succeed with S_OK (HRESULT=0x{:08x}; S_FALSE=timeout)",
                hr.0 as u32
            )));
        }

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

        // Explicitly drop COM interfaces and end session before `_lib_guard` unloads dbgeng.dll.
        drop(client4);
        drop(symbols);
        drop(control4);
        drop(control);
        drop(_session_guard);
        drop(client);

        open_res?;
        analyze_res?;
        let bytes = std::fs::read(&log)?;
        let text = decode_log(&bytes);
        if !has_valid_analyze_output(&text) {
            return Err(WinError::Api(
                "dbgeng.dll produced no Bugcheck Analysis / BUGCHECK_CODE output".into(),
            ));
        }
        Ok(parse_analyze_output(&text, "dbgeng.dll"))
    }
}

/// `.logopen /u` writes UTF-16LE with a BOM.
fn decode_log(bytes: &[u8]) -> String {
    diag_core::text::decode_text(bytes)
}
