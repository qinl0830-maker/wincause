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

fn value_after(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim();
    (!rest.is_empty()).then(|| rest.to_string())
}

/// Parse `!analyze -v` output.
pub fn parse_analyze_output(text: &str, engine: &str) -> SymbolAnalysis {
    let mut a = SymbolAnalysis {
        engine: engine.to_string(),
        tier: EvidenceTier::SymbolVerified,
        confidence: Confidence::High,
        ..Default::default()
    };
    let mut in_stack = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let t = line.trim_start();
        if in_stack {
            if t.is_empty() {
                in_stack = false;
                continue;
            }
            if a.stack.len() < 64 {
                a.stack.push(t.to_string());
            }
            continue;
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
        let lower = t.to_ascii_lowercase();
        if lower.contains("symbols could not be loaded")
            || lower.contains("your debugger is not using the correct symbols")
            || lower.contains("unable to load image")
            || lower.contains("*** error: symbol file could not be found")
        {
            a.symbol_warnings = true;
        }
    }
    if a.symbol_warnings {
        a.confidence = Confidence::Medium;
    }
    if a.module_name.is_none() && a.failure_bucket_id.is_none() {
        a.confidence = Confidence::Low;
    }
    a
}
