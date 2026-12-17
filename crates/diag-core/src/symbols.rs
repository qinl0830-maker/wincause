//! Parser for the text output of the Microsoft debugger extension `!analyze -v`
//! (produced by `cdb.exe`/`kd.exe` or DbgEng through `diag-win`).
//!
//! The keys (`MODULE_NAME:`, `IMAGE_NAME:`, `FAILURE_BUCKET_ID:` …) are part of
//! the stable, documented `!analyze` output format.

use serde::{Deserialize, Serialize};

use crate::model::{Confidence, EvidenceTier};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SymbolAnalysis {
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bugcheck_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_bucket_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_id_hash: Option<String>,
    #[serde(default)]
    pub stack: Vec<String>,
    /// True if the debugger complained about missing/mismatched symbols.
    pub symbol_warnings: bool,
    pub confidence: Confidence,
    pub tier: EvidenceTier,
}

impl SymbolAnalysis {
    /// True only when debugger output produced an attributed module/image and did not
    /// degrade to `Low` confidence. Header-only or bucket-only output is never `SymbolVerified`.
    pub fn is_verified(&self) -> bool {
        self.tier == EvidenceTier::SymbolVerified
            && self.confidence != Confidence::Low
            && (self.module_name.is_some() || self.image_name.is_some())
    }

    /// True if the debugger bugcheck code agrees with the dump header (or either is absent).
    pub fn matches_dump_code(&self, dump_code: u32) -> bool {
        match self.bugcheck_code {
            Some(c) if c != 0 && dump_code != 0 => {
                crate::dump::bugcheck::normalize(c) == crate::dump::bugcheck::normalize(dump_code)
            }
            _ => true,
        }
    }
}

fn value_after(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim();
    (!rest.is_empty()).then(|| rest.to_string())
}

fn is_analyze_section_header(t: &str) -> bool {
    if t.starts_with("***") {
        return true;
    }
    let Some((left, _)) = t.split_once(':') else {
        return false;
    };
    let key = left.trim();
    !key.is_empty()
        && key.len() >= 4
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_symbol_warning_line(lower: &str) -> bool {
    lower.contains("symbols could not be loaded")
        || lower.contains("your debugger is not using the correct symbols")
        || lower.contains("wrong symbols")
        || lower.contains("unable to load image")
        || lower.contains("unable to verify timestamp")
        || lower.contains("*** error: symbol file could not be found")
}

/// Parse `!analyze -v` output.
pub fn parse_analyze_output(text: &str, engine: &str) -> SymbolAnalysis {
    let mut a = SymbolAnalysis {
        engine: engine.to_string(),
        tier: EvidenceTier::OfflineQuickCheck,
        confidence: Confidence::Low,
        ..Default::default()
    };
    let mut in_stack = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let t = line.trim_start();
        let lower = t.to_ascii_lowercase();
        if is_symbol_warning_line(&lower) {
            a.symbol_warnings = true;
        }
        if in_stack {
            if t.is_empty() {
                in_stack = false;
                continue;
            }
            if is_analyze_section_header(t) {
                in_stack = false;
                // Fall through so this field or warning is parsed normally.
            } else {
                if a.stack.len() < 64 {
                    a.stack.push(t.to_string());
                }
                continue;
            }
        }
        if t.starts_with("STACK_TEXT:") {
            in_stack = true;
            continue;
        }
        if let Some(v) = value_after(t, "BUGCHECK_CODE") {
            a.bugcheck_code = u32::from_str_radix(v.trim_start_matches("0x"), 16).ok();
        } else if let Some(v) = value_after(t, "MODULE_NAME") {
            a.module_name = Some(v);
        } else if let Some(v) = value_after(t, "IMAGE_NAME") {
            a.image_name = Some(v);
        } else if let Some(v) = value_after(t, "PROCESS_NAME") {
            a.process_name = Some(v);
        } else if let Some(v) = value_after(t, "SYMBOL_NAME") {
            a.symbol_name = Some(v);
        } else if let Some(v) = value_after(t, "FAILURE_BUCKET_ID") {
            a.failure_bucket_id = Some(v);
        } else if let Some(v) = value_after(t, "FAILURE_ID_HASH") {
            a.failure_id_hash = Some(v);
        }
    }
    let has_module = a.module_name.is_some() || a.image_name.is_some();
    if has_module {
        a.tier = EvidenceTier::SymbolVerified;
        a.confidence = if a.symbol_warnings {
            Confidence::Medium
        } else {
            Confidence::High
        };
    } else {
        // Empty, header-only, or bucket-only output without an attributed module/image
        // stays unverified (OfflineQuickCheck / Low) so it never elevates offline candidates.
        a.tier = EvidenceTier::OfflineQuickCheck;
        a.confidence = Confidence::Low;
    }
    a
}
