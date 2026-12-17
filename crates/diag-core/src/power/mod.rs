//! Sleep / wake diagnosis.
//!
//! `powercfg /lastwake` alone is not trustworthy: on Modern Standby (S0ix)
//! machines it is frequently empty. The analyzer therefore:
//! 1. determines the sleep model (S0ix vs S3) first;
//! 2. on S0ix, treats SleepStudy (DRIPS residency, drain, top offenders) as the primary source;
//! 3. always adds active power requests, wake timers, wake-armed devices and the
//!    Power-Troubleshooter wake events from the log;
//! 4. reports `/lastwake` but flags it as "expected to be unhelpful" on S0ix.

pub mod powercfg;
pub mod sleepstudy;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{EvidenceTier, Incident, IncidentKind, Severity, SkippedItem};
use crate::text::Text;
pub use powercfg::{LastWake, PowerRequest, SleepCapabilities, SleepModel, WakeTimer};
pub use sleepstudy::{is_sleep_like, Offender, SleepSession, SleepStudyReport};

/// Collection status of one wake/power diagnostic source so JSON and terminal views
/// distinguish "not collected (needs admin)", "failed", "collected and empty", and "has data".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    #[default]
    NotCollected,
    Failed,
    Empty,
    Collected,
}

/// Raw inputs for the wake analyzer; every field is optional.
#[derive(Debug, Clone, Default)]
pub struct WakeInputs {
    pub capabilities: Option<SleepCapabilities>,
    pub sleepstudy: Option<SleepStudyReport>,
    pub requests: Option<Vec<PowerRequest>>,
    pub waketimers: Option<Vec<WakeTimer>>,
    pub wake_armed: Option<Vec<String>>,
    pub lastwake: Option<LastWake>,
    pub sleepstudy_status: Option<SourceStatus>,
    pub requests_status: Option<SourceStatus>,
    pub wake_timers_status: Option<SourceStatus>,
    pub wake_armed_status: Option<SourceStatus>,
    pub lastwake_status: Option<SourceStatus>,
    pub skipped: Vec<SkippedItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeEventSummary {
    /// Actual wake timestamp (`WakeTime` from Power-Troubleshooter if valid, else log write time).
    pub time: DateTime<Utc>,
    /// Event log write timestamp when distinct from `WakeTime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_time: Option<DateTime<Utc>>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_timer_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_timer_context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeDiagnosis {
    pub sleep_model: SleepModel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<SleepCapabilities>,
    pub sessions_analyzed: usize,
    /// Sleep sessions with DRIPS residency under the threshold.
    pub low_drips_sessions: Vec<SleepSession>,
    pub top_offenders: Vec<Offender>,
    pub requests: Vec<PowerRequest>,
    pub wake_timers: Vec<WakeTimer>,
    pub wake_armed_devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lastwake: Option<LastWake>,
    /// True when `/lastwake` returned nothing usable.
    pub lastwake_unhelpful: bool,
    pub wake_events: Vec<WakeEventSummary>,
    pub notes: Vec<Text>,
    pub sleepstudy_warnings: Vec<String>,
    #[serde(default)]
    pub sleepstudy_status: SourceStatus,
    #[serde(default)]
    pub requests_status: SourceStatus,
    #[serde(default)]
    pub wake_timers_status: SourceStatus,
    #[serde(default)]
    pub wake_armed_status: SourceStatus,
    #[serde(default)]
    pub lastwake_status: SourceStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedItem>,
}

/// DRIPS residency below this (percent) is reported as a low-DRIPS session.
pub const LOW_DRIPS_THRESHOLD: f64 = 80.0;

fn derive_status<T>(explicit: Option<SourceStatus>, data: Option<&[T]>) -> SourceStatus {
    if let Some(st) = explicit {
        return st;
    }
    match data {
        None => SourceStatus::NotCollected,
        Some([]) => SourceStatus::Empty,
        Some(_) => SourceStatus::Collected,
    }
}

/// Analyze wake inputs. `incidents` are the timeline incidents (for wake events).
/// Returns the diagnosis plus snapshot incidents that the rules engine can match.
pub fn analyze_wake(
    inputs: &WakeInputs,
    incidents: &[Incident],
    now: DateTime<Utc>,
) -> (WakeDiagnosis, Vec<Incident>) {
    let sleep_model = inputs
        .capabilities
        .as_ref()
        .map(|c| c.model())
        .unwrap_or(SleepModel::Unknown);
    let mut notes = Vec::new();
    let mut snap: Vec<Incident> = Vec::new();
    let mut push = |kind: IncidentKind, severity: Severity, summary: Text, tier: EvidenceTier| {
        snap.push(Incident {
            id: 0,
            time: now,
            severity,
            kind,
            provider: None,
            event_id: None,
            summary,
            repeat_count: 1,
            last_seen: None,
            occurrence_times: Vec::new(),
            snapshot: true,
            tier,
            source_host: None,
        });
    };

    let (mut low, mut sessions_analyzed, mut top, mut ss_warn) =
        (Vec::new(), 0, Vec::new(), Vec::new());
    if let Some(ss) = &inputs.sleepstudy {
        ss_warn = ss.warnings.clone();
        // Aggregate strictly over sleep-like sessions so Active/Shutdown blockers never leak in.
        top = sleepstudy::aggregate_sleep_sessions(&ss.sessions);
        for s in ss.sessions.iter().filter(|s| is_sleep_like(s)) {
            sessions_analyzed += 1;
            let drips_low = sleep_model != SleepModel::S3
                && s.drips_percent
                    .map(|d| d < LOW_DRIPS_THRESHOLD)
                    .unwrap_or(false);
            if drips_low {
                low.push(s.clone());
            }
            let top_off = s.offenders.first().map(|o| o.name.clone());
            let d = s
                .drips_percent
                .map(|d| format!("{d:.0}%"))
                .unwrap_or_else(|| "?".into());
            push(
                IncidentKind::SleepSession {
                    drips_percent: s.drips_percent,
                    duration_secs: s.duration_secs,
                    drain_rate_percent_per_hour: s.drain_rate_percent_per_hour,
                    top_offender: top_off.clone(),
                    sleep_model,
                },
                if drips_low {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                Text::new(
                    format!(
                        "Sleep session: DRIPS {d}{}",
                        top_off
                            .as_ref()
                            .map(|o| format!(", top offender {o}"))
                            .unwrap_or_default()
                    ),
                    format!(
                        "睡眠会话：深度休眠占比 {d}{}",
                        top_off
                            .as_ref()
                            .map(|o| format!("，主要元凶 {o}"))
                            .unwrap_or_default()
                    ),
                ),
                EvidenceTier::SleepStudy,
            );
        }
    } else if sleep_model == SleepModel::ModernStandbyS0ix {
        notes.push(Text::new(
            "This is a Modern Standby (S0ix) device but no SleepStudy report was analyzed; drain and wake culprits cannot be identified reliably without it.",
            "本机为现代待机（S0ix）设备，但未分析 SleepStudy 报告；缺少它就无法可靠判断待机耗电和唤醒元凶。",
        ));
    }

    let requests = inputs.requests.clone().unwrap_or_default();
    for r in &requests {
        push(
            IncidentKind::PowerRequest {
                category: r.category.clone(),
                requester_type: r.requester_type.clone(),
                name: r.name.clone(),
                sleep_model,
            },
            Severity::Info,
            Text::new(
                format!(
                    "Active power request {} by [{}] {}",
                    r.category, r.requester_type, r.name
                ),
                format!(
                    "活动的电源请求 {}，来自 [{}] {}",
                    r.category, r.requester_type, r.name
                ),
            ),
            EvidenceTier::PowercfgOutput,
        );
    }
    let wake_timers = inputs.waketimers.clone().unwrap_or_default();
    for t in &wake_timers {
        push(
            IncidentKind::WakeTimer {
                owner: t.owner.clone(),
                reason: t.reason.clone(),
            },
            Severity::Info,
            Text::new(
                format!("Wake timer set by {}", t.owner),
                format!("唤醒定时器，设置者 {}", t.owner),
            ),
            EvidenceTier::PowercfgOutput,
        );
    }
    let wake_armed = inputs.wake_armed.clone().unwrap_or_default();
    for d in &wake_armed {
        push(
            IncidentKind::WakeArmedDevice { device: d.clone() },
            Severity::Info,
            Text::new(
                format!("Device allowed to wake the PC: {d}"),
                format!("允许唤醒电脑的设备：{d}"),
            ),
            EvidenceTier::PowercfgOutput,
        );
    }

    let lastwake_unhelpful = inputs
        .lastwake
        .as_ref()
        .map(|l| l.is_unhelpful())
        .unwrap_or(true);
    if inputs.lastwake.is_some() && lastwake_unhelpful {
        notes.push(if sleep_model == SleepModel::ModernStandbyS0ix {
            Text::new(
                "powercfg /lastwake returned no wake source. This is expected on Modern Standby devices and does not mean nothing woke the PC; see SleepStudy and the wake events instead.",
                "powercfg /lastwake 未给出唤醒源。这在现代待机设备上很常见，并不代表没有东西唤醒电脑；请参考 SleepStudy 和唤醒事件记录。",
            )
        } else {
            Text::new(
                "powercfg /lastwake returned no wake source; using event-log wake records instead.",
                "powercfg /lastwake 未给出唤醒源，已改用事件日志中的唤醒记录。",
            )
        });
    }

    let wake_events: Vec<WakeEventSummary> = incidents
        .iter()
        .filter_map(|i| match &i.kind {
            IncidentKind::Wake {
                source,
                wake_time,
                wake_source_type,
                wake_timer_owner,
                wake_timer_context,
                ..
            } => {
                let actual_time = wake_time
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                let (time, recorded_time) = match actual_time {
                    Some(wt) if (wt - i.time).num_seconds().abs() > 1 => (wt, Some(i.time)),
                    Some(wt) => (wt, None),
                    None => (i.time, None),
                };
                Some(WakeEventSummary {
                    time,
                    recorded_time,
                    source: source
                        .clone()
                        .or_else(|| wake_timer_owner.clone())
                        .or_else(|| wake_source_type.clone())
                        .unwrap_or_else(|| "unknown".into()),
                    source_type: wake_source_type.clone(),
                    wake_timer_owner: wake_timer_owner.clone(),
                    wake_timer_context: wake_timer_context.clone(),
                })
            }
            _ => None,
        })
        .collect();

    let sleepstudy_status = inputs
        .sleepstudy_status
        .unwrap_or(match &inputs.sleepstudy {
            None => SourceStatus::NotCollected,
            Some(ss) if ss.sessions.is_empty() => SourceStatus::Empty,
            Some(_) => SourceStatus::Collected,
        });
    let requests_status = derive_status(inputs.requests_status, inputs.requests.as_deref());
    let wake_timers_status = derive_status(inputs.wake_timers_status, inputs.waketimers.as_deref());
    let wake_armed_status = derive_status(inputs.wake_armed_status, inputs.wake_armed.as_deref());
    let lastwake_status = inputs.lastwake_status.unwrap_or(match &inputs.lastwake {
        None => SourceStatus::NotCollected,
        Some(lw) if lw.is_unhelpful() => SourceStatus::Empty,
        Some(_) => SourceStatus::Collected,
    });

    (
        WakeDiagnosis {
            sleep_model,
            capabilities: inputs.capabilities.clone(),
            sessions_analyzed,
            low_drips_sessions: low,
            top_offenders: top,
            requests,
            wake_timers,
            wake_armed_devices: wake_armed,
            lastwake: inputs.lastwake.clone(),
            lastwake_unhelpful,
            wake_events,
            notes,
            sleepstudy_warnings: ss_warn,
            sleepstudy_status,
            requests_status,
            wake_timers_status,
            wake_armed_status,
            lastwake_status,
            skipped: inputs.skipped.clone(),
        },
        snap,
    )
}
