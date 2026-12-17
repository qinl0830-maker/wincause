//! Collected inputs → [`DiagnosticBundle`].

use chrono::{DateTime, Duration, Utc};

use crate::dump::DumpAnalysis;
use crate::fix::{self, FixContext};
use crate::model::*;
use crate::power::{analyze_wake, WakeInputs};
use crate::rules::RuleSet;
use crate::timeline::{self, TimelineConfig};

/// Everything the platform layer (or offline files) produced.
#[derive(Debug, Clone, Default)]
pub struct AnalysisInput {
    pub events: Vec<WinEvent>,
    pub dumps: Vec<DumpAnalysis>,
    pub wake: Option<WakeInputs>,
    pub system: Option<SystemSummary>,
    pub skipped: Vec<SkippedItem>,
    pub now: Option<DateTime<Utc>>,
    pub window_days: i64,
    pub fix_context: Option<FixContext>,
}

/// Run classification, de-noising, correlation, wake analysis, rules and fix suggestions.
pub fn analyze(input: AnalysisInput, rules: &RuleSet, cfg: &TimelineConfig) -> DiagnosticBundle {
    let now = input.now.unwrap_or_else(Utc::now);
    let window_days = if input.window_days > 0 {
        input.window_days
    } else {
        7
    };
    let since = now - Duration::days(window_days);

    let events: Vec<WinEvent> = input
        .events
        .into_iter()
        .filter(|e| e.time >= since && e.time <= now + Duration::minutes(5))
        .collect();
    let mut incidents = timeline::incidents_from_events(&events);
    incidents.extend(timeline::incidents_from_dumps(&input.dumps));
    let incidents = timeline::collapse_repeats(incidents, cfg.collapse_window);
    let incidents = timeline::finalize(incidents);

    let mut wake_diag = None;
    let mut all = incidents.clone();
    if let Some(w) = &input.wake {
        let (diag, snaps) = analyze_wake(w, &incidents, now);
        wake_diag = Some(diag);
        all.extend(snaps);
    }
    let incidents = timeline::finalize(all);
    let chains = timeline::correlate(&incidents, cfg);
    let findings = rules.evaluate(&incidents);

    let bugcheck_seen = incidents.iter().any(|i| match &i.kind {
        IncidentKind::BugCheck { .. } => true,
        IncidentKind::KernelPower41 { bugcheck_code, .. } => *bugcheck_code != 0,
        _ => false,
    });
    let fixes = input
        .fix_context
        .map(|mut fc| {
            fc.bugcheck_seen |= bugcheck_seen;
            if fc.wake_armed.is_empty() {
                if let Some(w) = &wake_diag {
                    fc.wake_armed = w.wake_armed_devices.clone();
                }
            }
            fix::suggest(&fc)
        })
        .unwrap_or_default();

    DiagnosticBundle {
        schema_version: crate::BUNDLE_SCHEMA_VERSION,
        tool: crate::TOOL_NAME.to_string(),
        tool_version: crate::TOOL_VERSION.to_string(),
        generated_at: now,
        window_days,
        system: input.system,
        incidents,
        chains,
        findings,
        dumps: input.dumps,
        wake: wake_diag,
        skipped: input.skipped,
        fixes,
        redaction: None,
    }
}

/// Dump file bytes together with its true on-disk size and truncation status.
#[derive(Debug, Clone)]
pub struct DumpFileInput {
    pub path: String,
    pub bytes: Vec<u8>,
    pub file_size: u64,
    pub truncated: bool,
}

/// Analyze dump files with driver-change awareness: names of drivers installed in
/// the 72 h before each dump's crash time boost matching candidates.
pub fn analyze_dumps_with_events(
    files: &[(String, Vec<u8>)],
    events: &[WinEvent],
) -> (Vec<DumpAnalysis>, Vec<(String, String)>) {
    let inputs: Vec<DumpFileInput> = files
        .iter()
        .map(|(name, bytes)| DumpFileInput {
            path: name.clone(),
            file_size: bytes.len() as u64,
            bytes: bytes.clone(),
            truncated: false,
        })
        .collect();
    analyze_dump_inputs_with_events(&inputs, events)
}

/// Same as [`analyze_dumps_with_events`] while preserving actual on-disk file sizes
/// when large dumps (such as `MEMORY.DMP`) were read with a byte cap.
pub fn analyze_dump_inputs_with_events(
    files: &[DumpFileInput],
    events: &[WinEvent],
) -> (Vec<DumpAnalysis>, Vec<(String, String)>) {
    let incidents = timeline::incidents_from_events(events);
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    for f in files {
        let crash_time = crate::dump::parse_header(&f.bytes)
            .ok()
            .and_then(|h| h.crash_time);
        let changed = crash_time
            .map(|t| timeline::changed_driver_names_before(&incidents, t, Duration::hours(72)))
            .unwrap_or_default();
        match crate::dump::analyze_dump_bytes_with_size(
            &f.path,
            &f.bytes,
            f.file_size,
            f.truncated,
            &changed,
        ) {
            Ok(a) => ok.push(a),
            Err(e) => errors.push((f.path.clone(), e.to_string())),
        }
    }
    (ok, errors)
}
