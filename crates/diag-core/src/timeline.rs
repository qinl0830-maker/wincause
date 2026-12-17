//! Incident timeline: classification, de-noising and crash-chain correlation.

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
            let culprit = d.top_candidate().map(|c| c.module.clone());
            let symbol_module = d
                .symbol
                .as_ref()
                .and_then(|s| s.image_name.clone().or_else(|| s.module_name.clone()));
            let label = crate::dump::bugcheck::label(code);
            Some(Incident {
                id: 0,
                time: t,
                severity: Severity::Critical,
                kind: IncidentKind::BugCheck {
                    code,
                    params: d.dump.header.bugcheck_params,
                    dump_file: Some(d.file.clone()),
                    source: BugCheckSource::DumpFile,
                    culprit: culprit.clone(),
                    symbol_module: symbol_module.clone(),
                },
                provider: None,
                event_id: None,
                summary: Text::new(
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
                ),
                repeat_count: 1,
                last_seen: None,
                occurrence_times: vec![t],
                snapshot: false,
                tier: if d.symbol.is_some() {
                    EvidenceTier::SymbolVerified
                } else {
                    EvidenceTier::OfflineQuickCheck
                },
            })
        })
        .collect()
}

/// Collapse identical incidents that repeat within `window` into one row.
pub fn collapse_repeats(mut incidents: Vec<Incident>, window: Duration) -> Vec<Incident> {
    incidents.sort_by_key(|i| i.time);
    let mut out: Vec<Incident> = Vec::new();
    for mut inc in incidents {
        if inc.occurrence_times.is_empty() {
            inc.occurrence_times.push(inc.time);
        }
        let key = inc.kind.collapse_key();
        if !key.is_empty() && !inc.snapshot {
            if let Some(prev) = out.iter_mut().rev().find(|p| p.kind.collapse_key() == key) {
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

fn is_dump_marker(i: &Incident) -> bool {
    matches!(
        i.kind,
        IncidentKind::BugCheck {
            source: BugCheckSource::DumpFile,
            ..
        }
    )
}

fn incident_in_window(i: &Incident, start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
    if i.occurrence_times.is_empty() {
        i.time >= start && i.time <= end
    } else {
        i.occurrence_times.iter().any(|&t| t >= start && t <= end)
    }
}

fn can_join_cluster(cluster: &[&Incident], m: &Incident, cfg: &TimelineConfig) -> bool {
    // Two distinct dump files represent two separate crashes.
    if is_dump_marker(m) && cluster.iter().any(|x| is_dump_marker(x)) {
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
    let delta = m.time - cluster[0].time;
    if delta <= cfg.marker_cluster_window {
        return true;
    }
    // Overnight / delayed reboot: a dump file from before power-off can pair with
    // the next-boot KP41 / Event 1001 / Event 6008 up to 24 h later when codes match
    // (or Event 6008 joins an already-matched post-boot marker within 5 min).
    if delta <= Duration::hours(24)
        && cluster.iter().any(|x| is_dump_marker(x))
        && !is_dump_marker(m)
    {
        if let Some(mc) = marker_bugcheck_code(m) {
            if cluster
                .iter()
                .filter_map(|x| marker_bugcheck_code(x))
                .any(|cc| cc == mc)
            {
                return true;
            }
        }
        if matches!(m.kind, IncidentKind::DirtyShutdown { .. }) {
            if let Some(last_boot) = cluster
                .iter()
                .filter(|x| !is_dump_marker(x))
                .map(|x| x.time)
                .max()
            {
                if (m.time - last_boot).abs() <= Duration::minutes(5) {
                    return true;
                }
            }
        }
    }
    false
}

/// Group crash markers into crashes and attach precursors and recent driver changes.
pub fn correlate(incidents: &[Incident], cfg: &TimelineConfig) -> Vec<CrashChain> {
    let hist: Vec<&Incident> = incidents.iter().filter(|i| !i.snapshot).collect();
    let markers: Vec<&Incident> = hist
        .iter()
        .copied()
        .filter(|i| i.kind.is_crash_marker())
        .collect();

    // Cluster markers.
    let mut clusters: Vec<Vec<&Incident>> = Vec::new();
    for m in markers {
        match clusters.last_mut() {
            Some(c) if can_join_cluster(c, m, cfg) => c.push(m),
            _ => clusters.push(vec![m]),
        }
    }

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
            let window_start: DateTime<Utc> = crash_time
                - cfg.precursor_window
                - if exact {
                    Duration::zero()
                } else {
                    cfg.boot_gap_allowance
                };
            // When crash_time is only the next-boot KP41 timestamp, exclude events
            // logged at the exact same second (or later) during the new boot.
            let window_end = if exact {
                crash_time
            } else {
                crash_time - Duration::seconds(1)
            };
            let precursors = hist
                .iter()
                .filter(|i| !i.kind.is_crash_marker() && !i.kind.is_change())
                .filter(|i| incident_in_window(i, window_start, window_end))
                .map(|i| i.id)
                .collect();
            let recent_driver_changes = hist
                .iter()
                .filter(|i| i.kind.is_change())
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
                recent_driver_changes,
            }
        })
        .collect()
}

/// Driver / file names changed shortly before `t` (used to boost dump candidates).
pub fn changed_driver_names_before(
    incidents: &[Incident],
    t: DateTime<Utc>,
    lookback: Duration,
) -> Vec<String> {
    incidents
        .iter()
        .filter(|i| i.time <= t && i.time >= t - lookback)
        .filter_map(|i| match &i.kind {
            IncidentKind::DriverChange { driver, .. } => driver.clone(),
            _ => None,
        })
        .flat_map(|d| {
            // "oem42.inf" says little; keep it, but also split "nvlddmkm.sys" style names.
            let stem = d.rsplit(['\\', '/']).next().unwrap_or(&d).to_string();
            vec![stem]
        })
        .collect()
}
