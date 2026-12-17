//! Windows implementation. Compiled only with `#[cfg(windows)]`.

pub mod eventlog;
pub mod fix;
pub mod power;
pub mod symbols;
pub mod sysinfo;

use std::path::{Path, PathBuf};
use std::process::Command;

use windows::core::PCWSTR;
use windows::Win32::Globalization::{
    GetOEMCP, GetUserDefaultUILanguage, MultiByteToWideChar, CP_OEMCP, MB_ERR_INVALID_CHARS,
    MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::UI::Shell::IsUserAnAdmin;

use crate::{Result, WinError};

/// Null-terminated UTF-16 buffer for `PCWSTR` arguments.
pub struct WideString(Vec<u16>);

impl WideString {
    pub fn new(s: &str) -> Self {
        WideString(s.encode_utf16().chain(std::iter::once(0)).collect())
    }
    pub fn pcwstr(&self) -> PCWSTR {
        PCWSTR(self.0.as_ptr())
    }
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

pub fn ui_lang_is_chinese() -> bool {
    // PRIMARYLANGID(LANGID) == LANG_CHINESE (0x04)
    (unsafe { GetUserDefaultUILanguage() } & 0x3ff) == 0x04
}

/// Console tools such as `powercfg` and `reg` write in the active OEM code page
/// (e.g. CP936 on Simplified Chinese Windows, CP65001 when UTF-8 is enabled).
pub fn decode_oem(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return diag_core::text::decode_text(bytes);
    }
    if bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let oem_cp = unsafe { GetOEMCP() };
    if oem_cp == 65001 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // Prefer strict OEM code page decoding first so valid GBK/CP936 sequences like `C2 A9`
    // are not misread as UTF-8. Fall back to UTF-8 if the child emitted UTF-8 anyway.
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, MB_ERR_INVALID_CHARS, bytes, None);
        if n > 0 {
            let mut wide = vec![0u16; n as usize];
            let written =
                MultiByteToWideChar(CP_OEMCP, MB_ERR_INVALID_CHARS, bytes, Some(&mut wide));
            if written > 0 {
                return String::from_utf16_lossy(&wide[..written as usize]);
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
        if n <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; n as usize];
        MultiByteToWideChar(
            CP_OEMCP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        );
        String::from_utf16_lossy(&wide)
    }
}

/// Resolve `%SystemRoot%\System32` strictly via `GetSystemDirectoryW`, resizing the
/// buffer when needed and failing closed (never falling back to untrusted `SystemRoot`).
pub fn system32_dir() -> Result<PathBuf> {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Err(WinError::Api("GetSystemDirectoryW failed".into()));
    }
    if len >= buf.len() {
        buf = vec![0u16; len + 1];
        let len2 = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err(WinError::Api(
                "GetSystemDirectoryW failed after resize".into(),
            ));
        }
        return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len2])));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Resolve a built-in Windows executable inside `%SystemRoot%\System32` so elevated
/// invocations cannot be hijacked by a binary in the current working directory or PATH.
pub fn system32_exe(name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.contains(['\\', '/', ':']) || name.contains("..") {
        return Err(WinError::Api(format!(
            "invalid system32 executable name {name:?}"
        )));
    }
    Ok(system32_dir()?.join(name))
}

/// Run a program and return decoded stdout (+stderr on failure).
pub fn run(program: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => WinError::NotFound(program.display().to_string()),
            _ => WinError::Io(e),
        })?;
    let stdout = decode_oem(&out.stdout);
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = decode_oem(&out.stderr);
        let text = format!("{}{}", stdout.trim(), stderr.trim());
        let lower = text.to_lowercase();
        let cmd = format!("{} {}", program.display(), args.join(" "));
        if lower.contains("administrator")
            || lower.contains("access is denied")
            || text.contains("管理员")
            || text.contains("拒绝访问")
        {
            return Err(WinError::AccessDenied(cmd));
        }
        Err(WinError::Command {
            cmd,
            code: out.status.code(),
            output: text,
        })
    }
}
