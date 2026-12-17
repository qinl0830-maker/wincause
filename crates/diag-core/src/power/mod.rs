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

use crate::model::{EvidenceTier, Incident, IncidentKind, Severity};
use crate::text::Text;
pub use powercfg::{LastWake, PowerRequest, SleepCapabilities, SleepModel, WakeTimer};
pub use sleepstudy::{Offender, SleepSession, SleepStudyReport};

/// Raw inputs for the wake analyzer; every field is optional.
#[derive(Debug, Clone, Default)]
pub struct WakeInputs {
    pub capabilities: Option<SleepCapabilities>,
    pub sleepstudy: Option<SleepStudyReport>,
    pub requests: Option<Vec<PowerRequest>>,
    pub waketimers: Option<Vec<WakeTimer>>,
    pub wake_armed: Option<Vec<String>>,
    pub lastwake: Option<LastWake>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeEventSummary {
    pub time: DateTime<Utc>,
    pub source: String,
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
}

/// DRIPS residency below this (percent) is reported as a low-DRIPS session.
pub const LOW_DRIPS_THRESHOLD: f64 = 80.0;

fn is_sleep_like(s: &SleepSession) -> bool {
    match &s.kind {
        None => true,
        Some(k) => {
            let t = k.trim();
            // Real Windows SleepStudy ScenarioInstance Type enum:
            // 0 = Active (screen on), 1 = Screen Off, 2 = Sleep / Modern Standby,
            // 3 = Hibernate, 4 = Shutdown, 5 = Abnormal Shutdown / BugCheck.
            if matches!(t, "0" | "4" | "5") {
                return false;
            }
            let l = t.to_ascii_lowercase();
            !(l.contains("active") && !l.contains("inactive"))
                && !l.contains("screen on")
                && !l.contains("shutdown")
                && !l.contains("abnormal")
        }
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
        });
    };

    let (mut low, mut sessions_analyzed, mut top, mut ss_warn) =
        (Vec::new(), 0, Vec::new(), Vec::new());
    if let Some(ss) = &inputs.sleepstudy {
        ss_warn = ss.warnings.clone();
        top = ss.top_offenders.clone();
        for s in ss.sessions.iter().filter(|s| is_sleep_like(s)) {
            sessions_analyzed += 1;
            let drips_low = s
                .drips_percent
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
            IncidentKind::Wake { source, .. } => Some(WakeEventSummary {
                time: i.time,
                source: source.clone().unwrap_or_else(|| "unknown".into()),
            }),
            _ => None,
        })
        .collect();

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
        },
        snap,
    )
}
