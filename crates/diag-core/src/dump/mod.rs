//! Offline quick-check engine for Windows x64 kernel crash dumps
//! (`C:\Windows\Minidump\*.dmp`, `MEMORY.DMP` header).
//!
//! This is deliberately a *header + triage* reader. It extracts what the file
//! states verbatim (bug check code, parameters, build, timestamp, driver list)
//! and performs address-range lookups. It never claims to produce a call stack;
//! that is the job of the optional symbol engine (`crate::symbols`).

pub mod bugcheck;
pub mod culprit;
pub mod layout;
pub mod synth;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{EvidenceTier, Hex64};
use crate::symbols::SymbolAnalysis;
use crate::text::Text;
use culprit::CulpritCandidate;
use layout as L;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DumpError {
    #[error("file too small ({0} bytes) to be a Windows kernel dump")]
    TooSmall(usize),
    #[error("this is a user-mode minidump (MDMP), not a kernel crash dump; analyze it with WinDbg or the application's crash tooling")]
    UserModeMinidump,
    #[error("32-bit kernel dumps (PAGEDUMP) are not supported")]
    Dump32Unsupported,
    #[error("not a Windows kernel dump (signature mismatch)")]
    BadSignature,
}

// ---------------------------------------------------------------------------
// Little-endian readers that never panic
// ---------------------------------------------------------------------------

pub(crate) fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
pub(crate) fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
pub(crate) fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn ascii_field(b: &[u8], o: usize, len: usize) -> Option<String> {
    let s = b.get(o..o + len)?;
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    let s = &s[..end];
    if s.is_empty() || !s.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
        return None;
    }
    let t = String::from_utf8_lossy(s).trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// Convert a Windows FILETIME (100 ns ticks since 1601-01-01 UTC) to UTC.
pub fn filetime_to_utc(ft: u64) -> Option<DateTime<Utc>> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let nanos = ((ft % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

/// Inverse of [`filetime_to_utc`] (used by fixtures).
pub fn utc_to_filetime(t: DateTime<Utc>) -> u64 {
    ((t.timestamp() + 11_644_473_600) as u64) * 10_000_000
        + (t.timestamp_subsec_nanos() / 100) as u64
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// Fields read from `DUMP_HEADER64`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DumpHeader {
    pub major_version: u32,
    /// OS build number (`MinorVersion`), e.g. 22631.
    pub build_number: u32,
    pub machine: String,
    pub processors: u32,
    pub bugcheck_code: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bugcheck_name: Option<String>,
    pub bugcheck_params: [Hex64; 4],
    pub dump_type: u32,
    pub dump_type_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_uptime_secs: Option<u64>,
    pub product_type: u32,
    pub kd_debugger_data_block: Hex64,
    pub ps_loaded_module_list: Hex64,
    pub exception_code: u32,
    pub exception_address: Hex64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_rip: Option<Hex64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_user: Option<String>,
}

/// Fields read from `TRIAGE_DUMP64` (small memory dumps only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageInfo {
    pub service_pack_build: u32,
    pub size_of_dump: u32,
    /// `None` = signature not found at `ValidOffset`; `Some(label)` says which spelling matched.
    pub valid_signature: Option<String>,
    pub driver_count: u32,
    pub driver_entry_stride: Option<u32>,
    pub call_stack_size: u32,
    pub top_of_stack: Hex64,
    pub layout_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriverEntry {
    pub name: String,
    pub base: Hex64,
    pub size: u32,
    /// PE `TimeDateStamp` from the loader entry (UNVERIFIED offset; see `layout.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u32>,
    /// `timestamp` as a date if it looks like one. Many Microsoft binaries use a
    /// reproducible-build hash instead of a date, so absence is normal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<DateTime<Utc>>,
    pub microsoft_core: bool,
}

impl DriverEntry {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base.0 && addr < self.base.0.saturating_add(self.size as u64)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnloadedDriver {
    pub name: String,
    pub start: Hex64,
    pub end: Hex64,
    /// The dump only stores the first 12 characters inline.
    pub name_truncated: bool,
}

/// Result of parsing one dump file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelDump {
    pub header: DumpHeader,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<TriageInfo>,
    pub drivers: Vec<DriverEntry>,
    pub unloaded: Vec<UnloadedDriver>,
    /// Raw 8-byte values from the saved stack region (not serialized).
    #[serde(skip)]
    pub stack_values: Vec<u64>,
    pub warnings: Vec<String>,
}

/// Dump + ranking + optional symbol analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DumpAnalysis {
    pub file: String,
    pub file_size: u64,
    #[serde(flatten)]
    pub dump: KernelDump,
    pub candidates: Vec<CulpritCandidate>,
    pub tier: EvidenceTier,
    pub notes: Vec<Text>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolAnalysis>,
}

impl DumpAnalysis {
    /// Most likely non-Microsoft module according to the offline ranking.
    /// Pure raw stack scan heuristics never become the top candidate (I3).
    pub fn top_candidate(&self) -> Option<&CulpritCandidate> {
        self.candidates
            .iter()
            .find(|c| !c.microsoft_core && c.tier != EvidenceTier::StackScanHeuristic)
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse `DUMP_HEADER64`.
pub fn parse_header(b: &[u8]) -> Result<DumpHeader, DumpError> {
    if b.len() >= 4 && &b[0..4] == L::USER_MINIDUMP_MAGIC {
        return Err(DumpError::UserModeMinidump);
    }
    if b.len() < 8 {
        return Err(DumpError::TooSmall(b.len()));
    }
    if &b[0..4] != L::SIGNATURE {
        return Err(DumpError::BadSignature);
    }
    if &b[4..8] == L::VALID_DUMP32 {
        return Err(DumpError::Dump32Unsupported);
    }
    if &b[4..8] != L::VALID_DUMP64 {
        return Err(DumpError::BadSignature);
    }
    // Everything up to KdSecondaryVersion must be present.
    if b.len() < L::OFF_KD_SECONDARY_VERSION + 1 {
        return Err(DumpError::TooSmall(b.len()));
    }
    let r32 = |o| u32_at(b, o).unwrap_or(0);
    let r64 = |o| u64_at(b, o).unwrap_or(0);

    let machine_raw = r32(L::OFF_MACHINE_IMAGE_TYPE);
    let machine = match machine_raw {
        L::MACHINE_AMD64 => "x64".to_string(),
        L::MACHINE_ARM64 => "arm64".to_string(),
        other => format!("0x{other:x}"),
    };
    let code = r32(L::OFF_BUGCHECK_CODE);
    let dump_type = r32(L::OFF_DUMP_TYPE);
    let uptime = r64(L::OFF_SYSTEM_UPTIME);
    let context_rip = (machine_raw == L::MACHINE_AMD64)
        .then(|| u64_at(b, L::OFF_CONTEXT_RECORD + L::CTX_RIP))
        .flatten()
        .filter(|&v| v != 0)
        .map(Hex64);

    Ok(DumpHeader {
        major_version: r32(L::OFF_MAJOR_VERSION),
        build_number: r32(L::OFF_MINOR_VERSION),
        machine,
        processors: r32(L::OFF_NUMBER_PROCESSORS),
        bugcheck_code: code,
        bugcheck_name: bugcheck::name(code).map(String::from),
        bugcheck_params: [
            Hex64(r64(L::OFF_BUGCHECK_PARAMS)),
            Hex64(r64(L::OFF_BUGCHECK_PARAMS + 8)),
            Hex64(r64(L::OFF_BUGCHECK_PARAMS + 16)),
            Hex64(r64(L::OFF_BUGCHECK_PARAMS + 24)),
        ],
        dump_type,
        dump_type_name: L::dump_type_name(dump_type).to_string(),
        crash_time: filetime_to_utc(r64(L::OFF_SYSTEM_TIME)),
        system_uptime_secs: (uptime != 0).then_some(uptime / 10_000_000),
        product_type: r32(L::OFF_PRODUCT_TYPE),
        kd_debugger_data_block: Hex64(r64(L::OFF_KD_DEBUGGER_DATA_BLOCK)),
        ps_loaded_module_list: Hex64(r64(L::OFF_PS_LOADED_MODULE_LIST)),
        exception_code: r32(L::OFF_EXCEPTION_RECORD + L::EXC_CODE),
        exception_address: Hex64(r64(L::OFF_EXCEPTION_RECORD + L::EXC_ADDRESS)),
        context_rip,
        comment: ascii_field(b, L::OFF_COMMENT, L::LEN_COMMENT),
        version_user: ascii_field(b, L::OFF_VERSION_USER, L::LEN_VERSION_USER),
    })
}

/// Read a `DUMP_STRING` { u32 LengthInChars; WCHAR Buffer[] }, verifying the entire
/// length field and UTF-16 payload stay strictly within `limit` (e.g. `pool_off + pool_size`).
fn read_dump_string_bounded(b: &[u8], off: usize, limit: usize) -> Option<String> {
    let bound = limit.min(b.len());
    let start = off.checked_add(4)?;
    if start > bound {
        return None;
    }
    let len = u32_at(b, off)? as usize;
    if len == 0 || len > 260 {
        return None;
    }
    let end = start.checked_add(len.checked_mul(2)?)?;
    if end > bound {
        return None;
    }
    let raw = b.get(start..end)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s)
}

fn plausible_pe_timestamp(ts: u32) -> Option<DateTime<Utc>> {
    // 2000-01-01 .. 2040-01-01; outside that it is probably a reproducible-build hash.
    if (946_684_800..2_208_988_800).contains(&(ts as i64)) {
        DateTime::from_timestamp(ts as i64, 0)
    } else {
        None
    }
}

struct DriverListSpec {
    list_off: usize,
    count: usize,
    pool_off: usize,
    pool_size: usize,
}

fn try_driver_stride(b: &[u8], spec: &DriverListSpec, stride: usize) -> Option<Vec<DriverEntry>> {
    let mut out = Vec::with_capacity(spec.count);
    let pool_end = if spec.pool_size > 0 {
        spec.pool_off.checked_add(spec.pool_size)?
    } else {
        b.len()
    };
    if pool_end > b.len() {
        return None;
    }
    for i in 0..spec.count {
        let e = spec.list_off.checked_add(i.checked_mul(stride)?)?;
        let entry_end = e.checked_add(stride)?;
        if entry_end > b.len() {
            return None;
        }
        let ldr = e.checked_add(L::DRV_LDR_ENTRY)?;
        let name_off = u32_at(b, e.checked_add(L::DRV_NAME_OFFSET)?)? as usize;
        let in_pool = if spec.pool_size > 0 {
            name_off >= spec.pool_off && name_off < pool_end
        } else {
            name_off >= spec.list_off && name_off < b.len()
        };
        if !in_pool {
            return None;
        }
        let name = read_dump_string_bounded(b, name_off, pool_end)?;
        let base = u64_at(b, ldr + L::LDR_DLL_BASE)?;
        let size = u32_at(b, ldr + L::LDR_SIZE_OF_IMAGE)?;
        if base < L::KERNEL_SPACE_START || size == 0 || size > 0x1000_0000 {
            return None;
        }
        let mut timestamp = None;
        if stride == L::DRIVER_ENTRY_STRIDE_W10 {
            if let (Some(nr), Some(ts)) = (
                u32_at(b, ldr + L::LDR_SIZE_NOT_ROUNDED_W10),
                u32_at(b, ldr + L::LDR_TIMESTAMP_W10),
            ) {
                // Structural sanity: the unrounded size must be within one page of SizeOfImage.
                if nr != 0 && nr <= size && size - nr < 0x1000 {
                    timestamp = Some(ts);
                }
            }
        }
        out.push(DriverEntry {
            microsoft_core: culprit::is_microsoft_core(&name),
            timestamp_utc: timestamp.and_then(plausible_pe_timestamp),
            timestamp,
            name,
            base: Hex64(base),
            size,
        });
    }
    Some(out)
}

fn parse_drivers(
    b: &[u8],
    spec: &DriverListSpec,
    warnings: &mut Vec<String>,
) -> (Vec<DriverEntry>, Option<u32>) {
    if spec.count == 0 {
        return (Vec::new(), None);
    }
    if spec.count > 4096 || spec.list_off >= b.len() {
        warnings.push(format!(
            "driver list header looks invalid (count {}, offset 0x{:x}); driver list skipped",
            spec.count, spec.list_off
        ));
        return (Vec::new(), None);
    }
    let mut strides = Vec::new();
    if spec.pool_off > spec.list_off {
        let span = spec.pool_off - spec.list_off;
        if span.is_multiple_of(spec.count) {
            let s = span / spec.count;
            if (0x50..=0x200).contains(&s) {
                strides.push(s);
            }
        }
    }
    for s in L::DRIVER_ENTRY_STRIDE_CANDIDATES {
        if !strides.contains(s) {
            strides.push(*s);
        }
    }
    for s in strides {
        if let Some(v) = try_driver_stride(b, spec, s) {
            if s != L::DRIVER_ENTRY_STRIDE_W10 {
                warnings.push(format!(
                    "driver entry stride 0x{s:x} differs from the expected Windows 10/11 value 0x{:x}; driver timestamps not read",
                    L::DRIVER_ENTRY_STRIDE_W10
                ));
            }
            return (v, Some(s as u32));
        }
    }
    warnings.push("could not validate the driver list layout; driver list skipped (please report this dump's build number)".into());
    (Vec::new(), None)
}

fn parse_unloaded(b: &[u8], off: usize, warnings: &mut Vec<String>) -> Vec<UnloadedDriver> {
    if off == 0 || off >= b.len() {
        return Vec::new();
    }
    let Some(count) = u32_at(b, off) else {
        return Vec::new();
    };
    if count == 0 {
        return Vec::new();
    }
    if count > 100 {
        warnings.push(format!(
            "unloaded driver count {count} is implausible; list skipped"
        ));
        return Vec::new();
    }
    'base: for first in [off.checked_add(8), off.checked_add(4)]
        .into_iter()
        .flatten()
    {
        let mut out = Vec::new();
        for i in 0..count as usize {
            let Some(e) = i
                .checked_mul(L::UNLOADED_ENTRY_SIZE)
                .and_then(|d| first.checked_add(d))
            else {
                continue 'base;
            };
            let (Some(name_len), Some(start), Some(end)) = (
                e.checked_add(L::UNLOADED_NAME_LEN_FIELD)
                    .and_then(|o| u16_at(b, o)),
                e.checked_add(L::UNLOADED_START).and_then(|o| u64_at(b, o)),
                e.checked_add(L::UNLOADED_END).and_then(|o| u64_at(b, o)),
            ) else {
                continue 'base;
            };
            if start < L::KERNEL_SPACE_START || end <= start || end - start > 0x1000_0000 {
                continue 'base;
            }
            let chars = ((name_len as usize) / 2).min(L::UNLOADED_NAME_INLINE_CHARS);
            let Some(raw_start) = e.checked_add(L::UNLOADED_NAME_INLINE) else {
                continue 'base;
            };
            let Some(raw_end) = raw_start.checked_add(chars * 2) else {
                continue 'base;
            };
            let Some(raw) = b.get(raw_start..raw_end) else {
                continue 'base;
            };
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let Ok(name) = String::from_utf16(&units) else {
                continue 'base;
            };
            let name = name.trim_end_matches('\0').to_string();
            if name.is_empty() || name.chars().any(|c| c.is_control()) {
                continue 'base;
            }
            out.push(UnloadedDriver {
                name,
                start: Hex64(start),
                end: Hex64(end),
                name_truncated: (name_len as usize) / 2 > L::UNLOADED_NAME_INLINE_CHARS,
            });
        }
        return out;
    }
    warnings.push("could not validate the unloaded-driver list layout; list skipped".into());
    Vec::new()
}

/// Triage info, loaded drivers, unloaded drivers, raw stack values.
type TriageParts = (TriageInfo, Vec<DriverEntry>, Vec<UnloadedDriver>, Vec<u64>);

fn parse_triage(b: &[u8], warnings: &mut Vec<String>) -> Option<TriageParts> {
    let t = L::TRIAGE_HEADER_OFFSET;
    if b.len() < t + L::TRIAGE_HEADER_MIN {
        warnings.push("file ends before the triage header; only DUMP_HEADER64 was read".into());
        return None;
    }
    let r32 = |o: usize| u32_at(b, t + o).unwrap_or(0);
    let mut notes = vec![
        "TRIAGE_DUMP64 field order follows the public ntiodump.h lineage (UNVERIFIED on this build)".to_string(),
    ];

    let valid_off = r32(L::T_VALID_OFFSET) as usize;
    let valid_signature = match b.get(valid_off..valid_off.saturating_add(4)) {
        Some(s)
            if valid_off != 0
                && u32::from_le_bytes(s.try_into().unwrap()) == L::TRIAGE_VALID_U32 =>
        {
            Some("DGRT (u32)".to_string())
        }
        Some(s) if valid_off != 0 && s == b"DGRT" => Some("DGRT (bytes)".to_string()),
        _ => {
            warnings.push("triage validity signature not found at ValidOffset; the dump may be truncated or the layout differs".into());
            None
        }
    };
    let size_of_dump = r32(L::T_SIZE_OF_DUMP);
    if size_of_dump as usize != b.len() {
        notes.push(format!(
            "SizeOfDump field = {size_of_dump} bytes, file = {} bytes",
            b.len()
        ));
    }

    // Fail closed when the triage validity signature is missing: do not parse drivers
    // or stack and do not emit module candidates from an unverified triage block (I2).
    if valid_signature.is_none() {
        notes.push(
            "driver list and stack scan skipped because triage validity signature is missing"
                .into(),
        );
        return Some((
            TriageInfo {
                service_pack_build: r32(L::T_SERVICE_PACK_BUILD),
                size_of_dump,
                valid_signature: None,
                driver_count: r32(L::T_DRIVER_COUNT),
                driver_entry_stride: None,
                call_stack_size: r32(L::T_SIZE_OF_CALL_STACK),
                top_of_stack: Hex64(u64_at(b, t + L::T_TOP_OF_STACK).unwrap_or(0)),
                layout_notes: notes,
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ));
    }

    let spec = DriverListSpec {
        list_off: r32(L::T_DRIVER_LIST_OFFSET) as usize,
        count: r32(L::T_DRIVER_COUNT) as usize,
        pool_off: r32(L::T_STRING_POOL_OFFSET) as usize,
        pool_size: r32(L::T_STRING_POOL_SIZE) as usize,
    };
    let (drivers, stride) = parse_drivers(b, &spec, warnings);
    if let Some(s) = stride {
        notes.push(format!("driver entry stride self-validated as 0x{s:x}"));
    }
    let unloaded = parse_unloaded(b, r32(L::T_UNLOADED_DRIVERS_OFFSET) as usize, warnings);

    let cs_off = r32(L::T_CALL_STACK_OFFSET) as usize;
    let cs_size = r32(L::T_SIZE_OF_CALL_STACK) as usize;
    let mut stack_values = Vec::new();
    if cs_off != 0 && cs_size != 0 {
        match b.get(cs_off..cs_off.saturating_add(cs_size.min(0x10000))) {
            Some(region) => {
                stack_values = region
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|c| u64::from_le_bytes(*c))
                    .collect();
            }
            None => {
                warnings.push("saved stack region lies outside the file; stack scan skipped".into())
            }
        }
    }

    Some((
        TriageInfo {
            service_pack_build: r32(L::T_SERVICE_PACK_BUILD),
            size_of_dump,
            valid_signature,
            driver_count: spec.count as u32,
            driver_entry_stride: stride,
            call_stack_size: cs_size as u32,
            top_of_stack: Hex64(u64_at(b, t + L::T_TOP_OF_STACK).unwrap_or(0)),
            layout_notes: notes,
        },
        drivers,
        unloaded,
        stack_values,
    ))
}

/// Parse a kernel dump from memory. Never panics on malformed input.
pub fn parse_kernel_dump(b: &[u8]) -> Result<KernelDump, DumpError> {
    let header = parse_header(b)?;
    let mut warnings = Vec::new();
    if b.len() < L::HEADER64_SIZE {
        warnings.push(format!(
            "file is shorter than the 0x2000-byte header ({} bytes); it is probably truncated",
            b.len()
        ));
    }
    if header.machine != "x64" {
        warnings.push(format!(
            "machine type {} – only x64 context/driver layouts are implemented",
            header.machine
        ));
    }
    let mut dump = KernelDump {
        header,
        triage: None,
        drivers: Vec::new(),
        unloaded: Vec::new(),
        stack_values: Vec::new(),
        warnings: Vec::new(),
    };
    if dump.header.dump_type == L::DUMP_TYPE_TRIAGE {
        if dump.header.machine != "x64" {
            warnings.push(
                "skipping triage driver/stack layout parsing on non-x64 dump; only DUMP_HEADER64 fields were read"
                    .into(),
            );
        } else if let Some((mut t, d, u, s)) = parse_triage(b, &mut warnings) {
            if t.valid_signature.is_some() {
                let t_off = L::TRIAGE_HEADER_OFFSET;
                if dump.header.context_rip.is_none() {
                    let ctx_off = u32_at(b, t_off + L::T_CONTEXT_OFFSET).unwrap_or(0) as usize;
                    if ctx_off != 0 {
                        if let Some(rip) = ctx_off
                            .checked_add(L::CTX_RIP)
                            .and_then(|o| u64_at(b, o))
                            .filter(|&v| v >= L::KERNEL_SPACE_START)
                        {
                            dump.header.context_rip = Some(Hex64(rip));
                            t.layout_notes
                                .push("context RIP sourced from triage ContextOffset".into());
                        }
                    }
                }
                // Treat (exception_code, exception_address) as one atomic record:
                // only fall back to triage ExceptionOffset when BOTH header fields are zero,
                // never mixing a header code with a triage address (or vice versa) (I2).
                let exc_off = u32_at(b, t_off + L::T_EXCEPTION_OFFSET).unwrap_or(0) as usize;
                if exc_off != 0 {
                    let t_addr = exc_off
                        .checked_add(L::EXC_ADDRESS)
                        .and_then(|o| u64_at(b, o))
                        .unwrap_or(0);
                    let t_code = exc_off
                        .checked_add(L::EXC_CODE)
                        .and_then(|o| u32_at(b, o))
                        .unwrap_or(0);
                    if dump.header.exception_address.0 == 0 && dump.header.exception_code == 0 {
                        if t_addr != 0 || t_code != 0 {
                            dump.header.exception_address = Hex64(t_addr);
                            dump.header.exception_code = t_code;
                            t.layout_notes.push(
                                "exception record sourced from triage ExceptionOffset".into(),
                            );
                        }
                    } else if (t_addr != 0 && t_addr != dump.header.exception_address.0)
                        || (t_code != 0 && t_code != dump.header.exception_code)
                    {
                        warnings.push(format!(
                            "header exception record (code=0x{:x}, addr=0x{:x}) differs from triage exception record (code=0x{:x}, addr=0x{:x}); kept header record without mixing",
                            dump.header.exception_code,
                            dump.header.exception_address.0,
                            t_code,
                            t_addr
                        ));
                    }
                }
            }
            dump.triage = Some(t);
            dump.drivers = d;
            dump.unloaded = u;
            dump.stack_values = s;
        }
    } else {
        warnings.push(format!(
            "dump type {} ({}): the offline engine reads only the header of non-triage dumps; use symbol mode for driver lists",
            dump.header.dump_type, dump.header.dump_type_name
        ));
    }
    dump.warnings = warnings;
    Ok(dump)
}

/// Parse + rank. `recently_changed` holds driver/file names installed or updated
/// shortly before the crash (from the event timeline) and boosts matching modules.
pub fn analyze_dump_bytes(
    file: &str,
    bytes: &[u8],
    recently_changed: &[String],
) -> Result<DumpAnalysis, DumpError> {
    analyze_dump_bytes_with_size(file, bytes, bytes.len() as u64, false, recently_changed)
}

/// Same as [`analyze_dump_bytes`] while preserving actual on-disk file size when
/// the reader capped how many bytes were loaded (e.g. multi-GB `MEMORY.DMP`).
pub fn analyze_dump_bytes_with_size(
    file: &str,
    bytes: &[u8],
    actual_file_size: u64,
    truncated_by_reader: bool,
    recently_changed: &[String],
) -> Result<DumpAnalysis, DumpError> {
    let mut dump = parse_kernel_dump(bytes)?;
    if truncated_by_reader {
        let read_mib = bytes.len() as f64 / (1024.0 * 1024.0);
        let total_mib = actual_file_size as f64 / (1024.0 * 1024.0);
        dump.warnings.push(format!(
            "only the first {} bytes ({read_mib:.2} MiB) of {} bytes ({total_mib:.2} MiB) were read for offline header inspection",
            bytes.len(),
            actual_file_size
        ));
    }
    let triage_invalid = dump
        .triage
        .as_ref()
        .map(|t| t.valid_signature.is_none())
        .unwrap_or(false);
    let candidates = if dump.header.machine != "x64" || triage_invalid {
        Vec::new()
    } else {
        culprit::rank(&dump, recently_changed)
    };
    let mut notes = vec![Text::new(
        "Offline quick-check: the bug check code, parameters, build and timestamp are read verbatim from the file. \
         Module attribution below is an address-range lookup and raw stack scan, NOT a symbol-resolved call stack. \
         Run `wincause bsod --symbols` on Windows for verification.",
        "离线快检：蓝屏代码、参数、系统版本与时间直接读取自转储文件；下方的模块归因只是地址区间查找与原始栈扫描，\
         并非符号解析后的真实调用栈。如需验证，请在 Windows 上运行 `wincause bsod --symbols`。",
    )];
    if candidates.iter().all(|c| c.microsoft_core) && !candidates.is_empty() {
        notes.push(Text::new(
            "Only Microsoft core modules matched. That does NOT mean Windows itself is at fault: the real culprit is often \
             a third-party driver that corrupted memory earlier. Symbol analysis is recommended.",
            "只匹配到微软核心模块。这并不代表是 Windows 自身的问题：真凶常常是更早破坏内存的第三方驱动。建议进行符号分析。",
        ));
    }
    Ok(DumpAnalysis {
        file: file.to_string(),
        file_size: actual_file_size,
        dump,
        candidates,
        tier: EvidenceTier::OfflineQuickCheck,
        notes,
        symbol: None,
    })
}
