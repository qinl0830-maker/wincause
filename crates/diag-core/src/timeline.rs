//! Incident timeline: classification, de-noising and crash-chain correlation.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};

use crate::dump::DumpAnalysis;
use crate::events::classify::classify;
use crate::model::*;
use crate::text::Text;

#[derive(Debug, Clone)]
pub struct TimelineConfig {
    /// Window before a crash in which other incidents count as precursors.
    pub precursor_window: Duration,
    /// Crash markers this close to each other belong to the same crash.
    pub marker_cluster_window: Duration,
    /// Look-back for driver installs / updates before a crash.
    pub driver_lookback: Duration,
    /// Identical incidents within this window collapse into one row.
    pub collapse_window: Duration,
    /// When only Event 41 is known its timestamp is the *next boot*; the
    /// precursor window is extended back by this much to cover the reboot gap.
    pub boot_gap_allowance: Duration,
}

impl Default for TimelineConfig {
    fn default() -> Self {
        TimelineConfig {
            precursor_window: Duration::minutes(15),
            marker_cluster_window: Duration::minutes(30),
            driver_lookback: Duration::hours(72),
            collapse_window: Duration::minutes(60),
            boot_gap_allowance: Duration::minutes(10),
        }
    }
}

/// Classify events into incidents (unsorted ids are assigned later by [`finalize`]).
pub fn incidents_from_events(events: &[WinEvent]) -> Vec<Incident> {
    events
        .iter()
        .filter_map(|ev| {
            classify(ev).map(|(kind, severity, summary)| Incident {
                id: 0,
                time: ev.time,
                severity,
                kind,
                provider: Some(ev.provider.clone()),
                event_id: Some(ev.event_id),
                summary,
                repeat_count: 1,
                last_seen: None,
                occurrence_times: vec![ev.time],
                snapshot: false,
                tier: EvidenceTier::EventLog,
                source_host: ev.computer.clone(),
            })
        })
        .collect()
}

/// Create a BugCheck incident for each parsed dump that has a crash time.
pub fn incidents_from_dumps(dumps: &[DumpAnalysis]) -> Vec<Incident> {
    dumps
        .iter()
        .filter_map(|d| {
            let t = d.dump.header.crash_time?;
            let code = d.dump.header.bugcheck_code;
            let live_dump = crate::dump::bugcheck::is_live_dump_code(code);
            let culprit = d.top_candidate().map(|c| c.module.clone());
            let verified_sym = d
                .symbol
                .as_ref()
                .filter(|s| s.is_verified() && s.matches_dump_code(code));
            let symbol_module =
                verified_sym.and_then(|s| s.image_name.clone().or_else(|| s.module_name.clone()));
            let label = crate::dump::bugcheck::label(code);
            let summary = if live_dump {
                Text::new(
                    format!(
                        "Live kernel dump {label} (dump file){}",
                        symbol_module
                            .as_ref()
                            .map(|m| format!(", debugger blames {m}"))
                            .or(culprit.as_ref().map(|c| format!(", offline candidate {c}")))
                            .unwrap_or_default()
                    ),
                    format!(
                        "实时内核转储 {label}（转储文件）{}",
                        symbol_module
                            .as_ref()
                            .map(|m| format!("，调试器判定 {m}"))
                            .or(culprit.as_ref().map(|c| format!("，离线候选 {c}")))
                            .unwrap_or_default()
                    ),
                )
            } else {
                Text::new(
                    format!(
                        "Blue screen {label} (dump file){}",
                        symbol_module
                            .as_ref()
                            .map(|m| format!(", debugger blames {m}"))
                            .or(culprit.as_ref().map(|c| format!(", offline candidate {c}")))
                            .unwrap_or_default()
                    ),
                    format!(
                        "蓝屏 {label}（转储文件）{}",
                        symbol_module
                            .as_ref()
                            .map(|m| format!("，调试器判定 {m}"))
                            .or(culprit.as_ref().map(|c| format!("，离线候选 {c}")))
                            .unwrap_or_default()
                    ),
                )
            };
            Some(Incident {
                id: 0,
                time: t,
                severity: if live_dump {
                    Severity::Error
                } else {
                    Severity::Critical
                },
                kind: IncidentKind::BugCheck {
                    code,
                    params: d.dump.header.bugcheck_params,
                    dump_file: Some(d.file.clone()),
                    source: BugCheckSource::DumpFile,
                    culprit: culprit.clone(),
                    symbol_module: symbol_module.clone(),
                    live_dump,
                },
                provider: None,
                event_id: None,
                summary,
                repeat_count: 1,
                last_seen: None,
                occurrence_times: vec![t],
                snapshot: false,
                tier: if verified_sym.is_some() {
                    EvidenceTier::SymbolVerified
                } else {
                    EvidenceTier::OfflineQuickCheck
                },
                source_host: None,
            })
        })
        .collect()
}

fn hosts_compatible(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => true,
    }
}

/// Collapse identical incidents that repeat within `window` into one row.
/// Never collapses incidents from two different known hosts (I6).
pub fn collapse_repeats(mut incidents: Vec<Incident>, window: Duration) -> Vec<Incident> {
    incidents.sort_by_key(|i| i.time);
    let mut out: Vec<Incident> = Vec::new();
    for mut inc in incidents {
        if inc.occurrence_times.is_empty() {
            inc.occurrence_times.push(inc.time);
        }
        let key = inc.kind.collapse_key();
        if !key.is_empty() && !inc.snapshot {
            if let Some(prev) = out.iter_mut().rev().find(|p| {
                p.kind.collapse_key() == key
                    && hosts_compatible(p.source_host.as_deref(), inc.source_host.as_deref())
            }) {
                let last = prev.last_seen.unwrap_or(prev.time);
                if inc.time - last <= window {
                    prev.repeat_count += inc.repeat_count;
                    prev.last_seen = Some(inc.time);
                    prev.occurrence_times.extend(inc.occurrence_times);
                    continue;
                }
            }
        }
        out.push(inc);
    }
    out
}

/// Sort (history by time, snapshots last) and assign stable ids.
pub fn finalize(mut incidents: Vec<Incident>) -> Vec<Incident> {
    incidents.sort_by(|a, b| {
        a.snapshot
            .cmp(&b.snapshot)
            .then(a.time.cmp(&b.time))
            .then(a.kind.tag().cmp(b.kind.tag()))
    });
    for (i, inc) in incidents.iter_mut().enumerate() {
        inc.id = i;
    }
    incidents
}

fn marker_rank(i: &Incident) -> u8 {
    match &i.kind {
        IncidentKind::BugCheck {
            source: BugCheckSource::DumpFile,
            ..
        } => 0,
        IncidentKind::BugCheck { .. } => 1,
        IncidentKind::KernelPower41 { .. } => 2,
        IncidentKind::Whea { .. } => 3,
        _ => 4,
    }
}

fn marker_bugcheck_code(i: &Incident) -> Option<u32> {
    match &i.kind {
        IncidentKind::BugCheck { code, .. } if *code != 0 => {
            Some(crate::dump::bugcheck::normalize(*code))
        }
        IncidentKind::KernelPower41 { bugcheck_code, .. } if *bugcheck_code != 0 => {
            Some(crate::dump::bugcheck::normalize(*bugcheck_code))
        }
        _ => None,
    }
}

fn marker_bugcheck_params(i: &Incident) -> Option<[Hex64; 4]> {
    match &i.kind {
        IncidentKind::BugCheck { code, params, .. } if *code != 0 => Some(*params),
        IncidentKind::KernelPower41 {
            bugcheck_code,
            bugcheck_params,
            ..
        } if *bugcheck_code != 0 => Some(*bugcheck_params),
        _ => None,
    }
}

fn is_dump_marker(i: &Incident) -> bool {
    matches!(
        i.kind,
        IncidentKind::BugCheck {
            source: BugCheckSource::DumpFile,
            live_dump: false,
            ..
        }
    )
}

fn latest_hit_in_window(
    i: &Incident,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if i.occurrence_times.is_empty() {
        (i.time >= start && i.time <= end).then_some(i.time)
    } else {
        i.occurrence_times
            .iter()
            .copied()
            .filter(|&t| t >= start && t <= end)
            .max()
    }
}

fn cluster_host<'a>(cluster: &[&'a Incident]) -> Option<&'a str> {
    cluster.iter().find_map(|x| x.source_host.as_deref())
}

fn can_join_boot_cluster(cluster: &[&Incident], m: &Incident, cfg: &TimelineConfig) -> bool {
    if !hosts_compatible(cluster_host(cluster), m.source_host.as_deref()) {
        return false;
    }
    // Two different non-zero bug check codes are distinct crashes even within 30 min.
    if let Some(mc) = marker_bugcheck_code(m) {
        if cluster
            .iter()
            .filter_map(|x| marker_bugcheck_code(x))
            .any(|cc| cc != mc)
        {
            return false;
        }
    }
    // Two distinct KernelPower41 records in the same boot cluster only belong together if within 2 min
    // (normally each boot emits at most one KP41).
    if matches!(m.kind, IncidentKind::KernelPower41 { .. })
        && cluster
            .iter()
            .any(|x| matches!(x.kind, IncidentKind::KernelPower41 { .. }))
    {
        return false;
    }
    let last_t = cluster
        .iter()
        .map(|x| x.time)
        .max()
        .unwrap_or(cluster[0].time);
    m.time - last_t <= cfg.marker_cluster_window
}

/// Group crash markers into crashes (boot-first clustering + strict 1-to-1 dump pairing)
/// and attach precursors (with exact matched hit timestamps) and recent driver changes (I4, I5, I6).
pub fn correlate(incidents: &[Incident], cfg: &TimelineConfig) -> Vec<CrashChain> {
    let hist: Vec<&Incident> = incidents.iter().filter(|i| !i.snapshot).collect();
    let mut dump_markers: Vec<&Incident> = Vec::new();
    let mut log_markers: Vec<&Incident> = Vec::new();
    for &i in &hist {
        if !i.kind.is_crash_marker() {
            continue;
        }
        if is_dump_marker(i) {
            dump_markers.push(i);
        } else {
            log_markers.push(i);
        }
    }

    // Pass 1: group event-log markers into per-boot crash clusters.
    // This ensures morning Event 6008 + KP41 stay in one boot cluster, while two
    // separate same-code KP41 reboots 10 h apart stay two distinct clusters.
    let mut clusters: Vec<Vec<&Incident>> = Vec::new();
    for m in log_markers {
        if let Some(c) = clusters
            .iter_mut()
            .rev()
            .find(|c| can_join_boot_cluster(c, m, cfg))
        {
            c.push(m);
        } else {
            clusters.push(vec![m]);
        }
    }

    // Pass 2: one-to-one dump-to-boot-cluster pairing (each dump consumed at most once,
    // each boot cluster accepts at most one dump).
    let mut cluster_has_dump = vec![false; clusters.len()];
    let mut standalone_dumps: Vec<Vec<&Incident>> = Vec::new();
    for d in dump_markers {
        let d_code = marker_bugcheck_code(d);
        let d_params = marker_bugcheck_params(d);

        let mut best: Option<(usize, i32, i64)> = None; // (idx, priority, delta_secs)
        for (idx, c) in clusters.iter().enumerate() {
            if cluster_has_dump[idx] {
                continue;
            }
            if !hosts_compatible(cluster_host(c), d.source_host.as_deref()) {
                continue;
            }
            let c_time = c.iter().map(|x| x.time).min().unwrap();
            let delta = c_time - d.time;
            // Allow up to 5 min clock skew before, up to 24 h delayed reboot after.
            if delta < -Duration::minutes(5) || delta > Duration::hours(24) {
                continue;
            }
            let c_codes: Vec<u32> = c.iter().filter_map(|x| marker_bugcheck_code(x)).collect();
            if let Some(dc) = d_code {
                if !c_codes.is_empty() && !c_codes.contains(&dc) {
                    // Explicit code mismatch (e.g. 0x116 dump vs 0x9F KP41) — never pair.
                    continue;
                }
            }
            let code_matched = d_code.is_some() && c_codes.iter().any(|&cc| Some(cc) == d_code);
            if !code_matched && delta > cfg.marker_cluster_window {
                // Without a matching bug check code, only pair within the short 30-min window.
                continue;
            }
            let param_matched = match d_params {
                Some(dp) if dp.iter().any(|p| p.0 != 0) => c
                    .iter()
                    .filter_map(|x| marker_bugcheck_params(x))
                    .any(|cp| cp == dp),
                _ => false,
            };
            let priority = if param_matched {
                0
            } else if code_matched {
                1
            } else {
                2
            };
            let abs_secs = delta.num_seconds().abs();
            let better = match best {
                None => true,
                Some((_, bp, bd)) => (priority, abs_secs) < (bp, bd),
            };
            if better {
                best = Some((idx, priority, abs_secs));
            }
        }
        if let Some((idx, _, _)) = best {
            clusters[idx].push(d);
            cluster_has_dump[idx] = true;
        } else {
            standalone_dumps.push(vec![d]);
        }
    }
    clusters.extend(standalone_dumps);
    for c in &mut clusters {
        c.sort_by_key(|x| x.time);
    }
    clusters.sort_by_key(|c| c.iter().map(|x| x.time).min());

    clusters
        .into_iter()
        .enumerate()
        .map(|(n, cluster)| {
            let anchor = *cluster
                .iter()
                .min_by_key(|i| (marker_rank(i), i.time))
                .unwrap();
            let dump_time = cluster
                .iter()
                .filter(|i| is_dump_marker(i))
                .map(|i| i.time)
                .min();
            let (crash_time, exact) = match dump_time {
                Some(t) => (t, true),
                None => (cluster.iter().map(|i| i.time).min().unwrap(), false),
            };
            let window_dur = cfg.precursor_window
                + if exact {
                    Duration::zero()
                } else {
                    cfg.boot_gap_allowance
                };
            let window_start: DateTime<Utc> = crash_time - window_dur;
            // When crash_time is only the next-boot KP41 timestamp, exclude events
            // logged at the exact same second (or later) during the new boot.
            let window_end = if exact {
                crash_time
            } else {
                crash_time - Duration::seconds(1)
            };
            let host = cluster_host(&cluster);
            let mut precursors = Vec::new();
            let mut precursor_hit_times = BTreeMap::new();
            for i in hist
                .iter()
                .filter(|i| !i.kind.is_crash_marker() && !i.kind.is_change())
                .filter(|i| hosts_compatible(host, i.source_host.as_deref()))
            {
                if let Some(hit) = latest_hit_in_window(i, window_start, window_end) {
                    precursors.push(i.id);
                    precursor_hit_times.insert(i.id, hit);
                }
            }
            let recent_driver_changes = hist
                .iter()
                .filter(|i| i.kind.is_change())
                .filter(|i| hosts_compatible(host, i.source_host.as_deref()))
                .filter(|i| i.time >= crash_time - cfg.driver_lookback && i.time <= window_end)
                .map(|i| i.id)
                .collect();
            CrashChain {
                id: n,
                crash_time,
                crash_time_exact: exact,
                anchor: anchor.id,
                markers: cluster.iter().map(|i| i.id).collect(),
                precursors,
                precursor_window_mins: window_dur.num_minutes(),
                precursor_hit_times,
                recent_driver_changes,
            }
        })
        .collect()
}

/// Driver / file names successfully installed shortly before `t` (used to boost dump candidates).
/// Failed installations (`success == false`) are excluded (I8).
pub fn changed_driver_names_before(
    incidents: &[Incident],
    t: DateTime<Utc>,
    lookback: Duration,
) -> Vec<String> {
    incidents
        .iter()
        .filter(|i| i.time <= t && i.time >= t - lookback)
        .filter_map(|i| match &i.kind {
            IncidentKind::DriverChange {
                driver,
                success: true,
                ..
            } => driver.clone(),
            _ => None,
        })
        .flat_map(|d| {
            let stem = d.rsplit(['\\', '/']).next().unwrap_or(&d).to_string();
            vec![stem]
        })
        .collect()
}
