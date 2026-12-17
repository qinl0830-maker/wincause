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
    pub warnings: Vec<String>,
    pub now: Option<DateTime<Utc>>,
    pub window_days: i64,
    pub fix_context: Option<FixContext>,
}

/// Run classification, de-noising, correlation, wake analysis, rules and fix suggestions.
pub fn analyze(input: AnalysisInput, rules: &RuleSet, cfg: &TimelineConfig) -> DiagnosticBundle {
    let now = input.now.unwrap_or_else(Utc::now);
    // Clamp window_days into a safe positive range (1..=3650) with checked arithmetic (G7).
    let window_days = if input.window_days > 0 {
        input.window_days.min(3650)
    } else {
        7
    };
    let since = now
        .checked_sub_signed(Duration::days(window_days))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    let upper = now + Duration::minutes(5);

    let events = deduplicate_events(
        input
            .events
            .into_iter()
            .filter(|e| e.time >= since && e.time <= upper)
            .collect(),
    );
    let mut warnings = input.warnings;

    // Filter dump files into the active analysis window when building timeline incidents (I1):
    // dumps outside the window or lacking crash_time stay in `bundle.dumps` as attachments
    // with a warning rather than generating false crash chains inside the current window.
    let mut dumps_in_window: Vec<DumpAnalysis> = Vec::new();
    for d in &input.dumps {
        match d.dump.header.crash_time {
            Some(ct) if ct >= since && ct <= upper => dumps_in_window.push(d.clone()),
            Some(ct) => {
                warnings.push(format!(
                    "dump {} (crash time {}) is outside the {}-day analysis window and was excluded from crash chains",
                    d.file,
                    ct.format("%Y-%m-%d %H:%M UTC"),
                    window_days
                ));
            }
            None => {
                warnings.push(format!(
                    "dump {} has no crash timestamp and could not be paired on the timeline",
                    d.file
                ));
            }
        }
    }

    let mut incidents = timeline::incidents_from_events(&events);
    incidents.extend(timeline::incidents_from_dumps(&dumps_in_window));
    let incidents = timeline::collapse_repeats(incidents, cfg.collapse_window);
    let incidents = timeline::finalize(incidents);

    let has_wake_events = incidents.iter().any(|i| {
        matches!(
            i.kind,
            IncidentKind::Wake { .. }
                | IncidentKind::SleepEnter { .. }
                | IncidentKind::ResumeFromSleep
                | IncidentKind::ModernStandbyEnter { .. }
                | IncidentKind::ModernStandbyExit { .. }
        )
    });

    let mut wake_diag = None;
    let mut all = incidents.clone();
    if let Some(mut w) = input.wake.clone() {
        if w.skipped.is_empty() && !input.skipped.is_empty() {
            w.skipped = input.skipped.clone();
        }
        let (diag, snaps) = analyze_wake(&w, &incidents, now);
        wake_diag = Some(diag);
        all.extend(snaps);
    } else if has_wake_events {
        // Pure Power-Troubleshooter / sleep event input still produces a WakeDiagnosis (S12).
        let w = WakeInputs {
            skipped: input.skipped.clone(),
            ..Default::default()
        };
        let (diag, snaps) = analyze_wake(&w, &incidents, now);
        wake_diag = Some(diag);
        all.extend(snaps);
    }
    let incidents = timeline::finalize(all);
    let chains = timeline::correlate(&incidents, cfg);
    let findings = rules.evaluate_with_chains(&incidents, &chains);

    let bugcheck_seen = incidents.iter().any(|i| match &i.kind {
        IncidentKind::BugCheck { live_dump, .. } => !*live_dump,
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
        warnings,
        fixes,
        redaction: None,
    }
}

/// Deduplicate events from overlapping sources (e.g. EVTX + XML export of the same log)
/// using `(host, channel, record_id, timestamp)` when `record_id` is present, or full
/// normalized event fields otherwise (I6).
pub fn deduplicate_events(events: Vec<WinEvent>) -> Vec<WinEvent> {
    use std::collections::BTreeSet;
    let mut seen_rec: BTreeSet<(String, String, u64, i64)> = BTreeSet::new();
    let mut seen_norec: BTreeSet<(String, String, String, u32, i64, Vec<String>)> = BTreeSet::new();
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        let host = ev.computer.as_deref().unwrap_or("").to_ascii_lowercase();
        let ch = ev.channel.to_ascii_lowercase();
        let keep = match ev.record_id {
            Some(rid) => seen_rec.insert((host, ch, rid, ev.time.timestamp())),
            None => seen_norec.insert((
                host,
                ch,
                ev.provider.to_ascii_lowercase(),
                ev.event_id,
                ev.time.timestamp_millis(),
                ev.data_list.clone(),
            )),
        };
        if keep {
            out.push(ev);
        }
    }
    out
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
