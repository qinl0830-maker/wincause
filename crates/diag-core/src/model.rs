//! Core data structures shared by every module.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::dump::DumpAnalysis;
use crate::fix::FixAction;
use crate::power::WakeDiagnosis;
use crate::redact::RedactionAudit;
use crate::text::{Lang, Text, TextList};

// ---------------------------------------------------------------------------
// Small value types
// ---------------------------------------------------------------------------

/// A 64-bit value (address / bugcheck parameter) serialized as `"0x..."` so that
/// humans and LLMs read it the way WinDbg prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hex64(pub u64);

impl fmt::Display for Hex64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:016x}", self.0)
    }
}

impl Serialize for Hex64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Hex64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_u64_lenient(&s)
            .map(Hex64)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid hex value {s:?}")))
    }
}

/// Parse `0x1A` (hex) or `26` (decimal). Decimal unless prefixed with `0x`/`0X`.
/// Returns `None` on garbage.
pub fn parse_u64_lenient(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// How sure we are about a conclusion.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    #[default]
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn raise(self) -> Self {
        match self {
            Confidence::Low => Confidence::Medium,
            _ => Confidence::High,
        }
    }
    pub fn lower(self) -> Self {
        match self {
            Confidence::High => Confidence::Medium,
            _ => Confidence::Low,
        }
    }
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Confidence::Low, Lang::En) => "low",
            (Confidence::Medium, Lang::En) => "medium",
            (Confidence::High, Lang::En) => "high",
            (Confidence::Low, Lang::Zh) => "低",
            (Confidence::Medium, Lang::Zh) => "中",
            (Confidence::High, Lang::Zh) => "高",
        }
    }
}

/// Where a piece of evidence comes from. Reports always show this so that a
/// guess from raw bytes is never mistaken for a symbol-verified call stack.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTier {
    /// Windows event log record.
    #[default]
    EventLog,
    /// Offline header/triage parse of a kernel minidump, no symbols.
    OfflineQuickCheck,
    /// Raw stack scan for addresses inside driver ranges (heuristic, not an unwound stack).
    StackScanHeuristic,
    /// Microsoft debug engine with PDB symbols (`!analyze -v`).
    SymbolVerified,
    /// `powercfg /sleepstudy` report.
    SleepStudy,
    /// Other `powercfg` command output.
    PowercfgOutput,
}

impl EvidenceTier {
    pub fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (EvidenceTier::EventLog, Lang::En) => "event log",
            (EvidenceTier::OfflineQuickCheck, Lang::En) => "offline quick-check (no symbols)",
            (EvidenceTier::StackScanHeuristic, Lang::En) => "raw stack scan (heuristic)",
            (EvidenceTier::SymbolVerified, Lang::En) => "symbol-verified",
            (EvidenceTier::SleepStudy, Lang::En) => "SleepStudy",
            (EvidenceTier::PowercfgOutput, Lang::En) => "powercfg",
            (EvidenceTier::EventLog, Lang::Zh) => "事件日志",
            (EvidenceTier::OfflineQuickCheck, Lang::Zh) => "离线快检（无符号）",
            (EvidenceTier::StackScanHeuristic, Lang::Zh) => "原始栈扫描（启发式）",
            (EvidenceTier::SymbolVerified, Lang::Zh) => "符号验证",
            (EvidenceTier::SleepStudy, Lang::Zh) => "SleepStudy 报告",
            (EvidenceTier::PowercfgOutput, Lang::Zh) => "powercfg 输出",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn symbol(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Error => "ERROR",
            Severity::Critical => "CRIT",
        }
    }
}

// ---------------------------------------------------------------------------
// Raw event
// ---------------------------------------------------------------------------

/// A Windows event normalized from Event XML (live `EvtRender`, `wevtutil`, or EVTX file).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WinEvent {
    pub provider: String,
    pub event_id: u32,
    pub level: u8,
    pub channel: String,
    pub time: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<u64>,
    /// Named `<Data Name="...">` values (and `UserData` leaves).
    #[serde(default)]
    pub data: BTreeMap<String, String>,
    /// Every `<Data>` value in document order (named or not) for positional access.
    #[serde(default)]
    pub data_list: Vec<String>,
}

impl WinEvent {
    /// Named value, case-insensitive on the name. Empty strings count as missing.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.trim().is_empty())
    }

    /// Named value or, if the event uses unnamed `<Data>` elements, the value at `index`.
    pub fn get_or_pos(&self, name: &str, index: usize) -> Option<&str> {
        self.get(name).or_else(|| {
            if self.data.is_empty() {
                self.data_list
                    .get(index)
                    .map(|s| s.as_str())
                    .filter(|v| !v.trim().is_empty())
            } else {
                None
            }
        })
    }

    pub fn get_u64(&self, name: &str) -> Option<u64> {
        self.get(name).and_then(parse_u64_lenient)
    }
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------

/// What Event ID 41 most likely means, decoded from its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kp41Interpretation {
    /// `BugcheckCode != 0`: the system blue-screened (a dump may or may not exist).
    BugcheckRecorded,
    /// `BugcheckCode == 0` and `PowerButtonTimestamp != 0`: the power button was held.
    PowerButtonHeld,
    /// `BugcheckCode == 0` and no button press: power was cut, the PSU tripped, an
    /// overheating/firmware shutdown, or a hard hang. Event 41 is the *result*.
    NoBugcheckPowerLossOrHang,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BugCheckSource {
    /// Event 1001 from WER-SystemErrorReporting / BugCheck.
    EventLog,
    /// Parsed kernel dump file.
    DumpFile,
}

/// Normalized incident kinds. `tag()` gives the snake-case name used by rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IncidentKind {
    KernelPower41 {
        bugcheck_code: u32,
        bugcheck_params: [Hex64; 4],
        power_button_timestamp: u64,
        sleep_in_progress: u32,
        connected_standby_in_progress: bool,
        interpretation: Kp41Interpretation,
    },
    BugCheck {
        code: u32,
        params: [Hex64; 4],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dump_file: Option<String>,
        source: BugCheckSource,
        /// Top offline culprit candidate (module), if the dump analysis produced one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        culprit: Option<String>,
        /// Module named by the symbol engine, if symbol analysis ran.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol_module: Option<String>,
        /// True for known non-rebooting live kernel dump codes (e.g. 0x117, 0x141).
        #[serde(default)]
        live_dump: bool,
    },
    DirtyShutdown {
        /// Shutdown timestamp reported inside Event 6008's data fields, if present.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reported_shutdown_time: Option<String>,
    },
    AppCrash {
        app: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_version: Option<String>,
        module: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exception_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fault_offset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_path: Option<String>,
    },
    AppHang {
        app: String,
    },
    WerReport {
        event_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        p1: Option<String>,
    },
    GpuTdr {
        driver: String,
    },
    Whea {
        whea_id: u32,
        fatal: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_source: Option<String>,
    },
    SleepEnter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ResumeFromSleep,
    ModernStandbyEnter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ModernStandbyExit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Wake {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sleep_time: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_time: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_source_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_timer_owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_timer_context: Option<String>,
    },
    DriverChange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default = "default_true")]
        success: bool,
    },
    UpdateInstalled {
        title: String,
        success: bool,
    },
    // ---- snapshot items produced by the wake analyzer (not historical events) ----
    SleepSession {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drips_percent: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_secs: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drain_rate_percent_per_hour: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        top_offender: Option<String>,
        #[serde(default)]
        sleep_model: crate::power::SleepModel,
    },
    PowerRequest {
        category: String,
        requester_type: String,
        name: String,
        #[serde(default)]
        sleep_model: crate::power::SleepModel,
    },
    WakeTimer {
        owner: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    WakeArmedDevice {
        device: String,
    },
}

impl IncidentKind {
    /// Stable snake-case tag used by the rules engine and reports.
    pub fn tag(&self) -> &'static str {
        match self {
            IncidentKind::KernelPower41 { .. } => "kernel_power_41",
            IncidentKind::BugCheck { .. } => "bug_check",
            IncidentKind::DirtyShutdown { .. } => "dirty_shutdown",
            IncidentKind::AppCrash { .. } => "app_crash",
            IncidentKind::AppHang { .. } => "app_hang",
            IncidentKind::WerReport { .. } => "wer_report",
            IncidentKind::GpuTdr { .. } => "gpu_tdr",
            IncidentKind::Whea { .. } => "whea",
            IncidentKind::SleepEnter { .. } => "sleep_enter",
            IncidentKind::ResumeFromSleep => "resume_from_sleep",
            IncidentKind::ModernStandbyEnter { .. } => "modern_standby_enter",
            IncidentKind::ModernStandbyExit { .. } => "modern_standby_exit",
            IncidentKind::Wake { .. } => "wake",
            IncidentKind::DriverChange { .. } => "driver_change",
            IncidentKind::UpdateInstalled { .. } => "update_installed",
            IncidentKind::SleepSession { .. } => "sleep_session",
            IncidentKind::PowerRequest { .. } => "power_request",
            IncidentKind::WakeTimer { .. } => "wake_timer",
            IncidentKind::WakeArmedDevice { .. } => "wake_armed_device",
        }
    }

    /// True for crash markers used to anchor crash chains.
    /// Live kernel dumps (0x117, 0x141) do not reboot the OS and are NOT crash markers.
    pub fn is_crash_marker(&self) -> bool {
        match self {
            IncidentKind::KernelPower41 { .. } | IncidentKind::DirtyShutdown { .. } => true,
            IncidentKind::BugCheck { live_dump, .. } => !*live_dump,
            IncidentKind::Whea { fatal, .. } => *fatal,
            _ => false,
        }
    }

    pub fn is_change(&self) -> bool {
        match self {
            IncidentKind::DriverChange { success, .. } => *success,
            IncidentKind::UpdateInstalled { success, .. } => *success,
            _ => false,
        }
    }

    /// Key used to collapse repeated incidents ("same thing again").
    pub fn collapse_key(&self) -> String {
        match self {
            IncidentKind::AppCrash {
                app,
                module,
                exception_code,
                ..
            } => format!(
                "app_crash|{}|{}|{}",
                app.to_lowercase(),
                module.to_lowercase(),
                exception_code.clone().unwrap_or_default()
            ),
            IncidentKind::AppHang { app } => format!("app_hang|{}", app.to_lowercase()),
            IncidentKind::GpuTdr { driver } => format!("gpu_tdr|{}", driver.to_lowercase()),
            IncidentKind::Whea {
                whea_id,
                fatal: false,
                error_source,
            } => {
                format!(
                    "whea|{}|{}",
                    whea_id,
                    error_source.clone().unwrap_or_default()
                )
            }
            IncidentKind::WerReport { event_name, p1 } => {
                format!("wer|{}|{}", event_name, p1.clone().unwrap_or_default())
            }
            IncidentKind::SleepEnter { .. } => "sleep_enter".into(),
            IncidentKind::ResumeFromSleep => "resume".into(),
            // Crashes (including fatal WHEA), wake / Modern Standby transitions,
            // driver/update changes and snapshots are never collapsed.
            _ => String::new(),
        }
    }
}

/// A de-noised, classified occurrence on the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: usize,
    pub time: DateTime<Utc>,
    pub severity: Severity,
    #[serde(flatten)]
    pub kind: IncidentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<u32>,
    pub summary: Text,
    /// How many identical incidents were collapsed into this one.
    #[serde(default = "one")]
    pub repeat_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// Individual timestamps of collapsed occurrences (for exact window checks).
    #[serde(skip)]
    pub occurrence_times: Vec<DateTime<Utc>>,
    /// True for current-state items (wake timers, power requests...) rather than history.
    #[serde(default)]
    pub snapshot: bool,
    pub tier: EvidenceTier,
    /// Internal source host identity for cross-machine isolation (never serialized).
    #[serde(skip)]
    pub source_host: Option<String>,
}

fn one() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

impl Incident {
    /// Exact unrounded numeric facts for rule `num_lt` / `num_gt` comparisons so display
    /// rounding (e.g. `79.96 -> "80.0"`, `3.04 -> "3.0"`) never breaks thresholds.
    pub fn numeric_facts(&self) -> BTreeMap<&'static str, f64> {
        let mut n = BTreeMap::new();
        n.insert("repeat_count", f64::from(self.repeat_count));
        if let IncidentKind::SleepSession {
            drips_percent,
            duration_secs,
            drain_rate_percent_per_hour,
            ..
        } = &self.kind
        {
            if let Some(v) = drips_percent {
                n.insert("drips_percent", *v);
            }
            if let Some(v) = duration_secs {
                n.insert("duration_secs", *v);
            }
            if let Some(v) = drain_rate_percent_per_hour {
                n.insert("drain_rate_percent_per_hour", *v);
            }
        }
        n
    }

    /// Facts exposed to the rules engine, as strings.
    pub fn facts(&self) -> BTreeMap<&'static str, String> {
        let mut f = BTreeMap::new();
        if let Some(p) = &self.provider {
            f.insert("provider", p.clone());
        }
        if let Some(id) = self.event_id {
            f.insert("event_id", id.to_string());
        }
        f.insert("repeat_count", self.repeat_count.to_string());
        match &self.kind {
            IncidentKind::KernelPower41 {
                bugcheck_code,
                power_button_timestamp,
                sleep_in_progress,
                connected_standby_in_progress,
                interpretation,
                ..
            } => {
                f.insert("bugcheck_code", format!("0x{bugcheck_code:x}"));
                f.insert("power_button", (*power_button_timestamp != 0).to_string());
                f.insert("sleep_in_progress", sleep_in_progress.to_string());
                f.insert(
                    "connected_standby_in_progress",
                    connected_standby_in_progress.to_string(),
                );
                f.insert(
                    "interpretation",
                    serde_json::to_value(interpretation)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default(),
                );
            }
            IncidentKind::BugCheck {
                code,
                params,
                culprit,
                symbol_module,
                source,
                dump_file,
                live_dump,
            } => {
                f.insert("bugcheck_code", format!("0x{code:x}"));
                f.insert("bugcheck_param1", format!("0x{:x}", params[0].0));
                f.insert("live_dump", live_dump.to_string());
                f.insert(
                    "from_dump",
                    matches!(source, BugCheckSource::DumpFile).to_string(),
                );
                f.insert("has_dump_file", dump_file.is_some().to_string());
                if let Some(c) = culprit {
                    f.insert("culprit", c.clone());
                }
                if let Some(m) = symbol_module {
                    f.insert("symbol_module", m.clone());
                }
            }
            IncidentKind::AppCrash {
                app,
                module,
                exception_code,
                ..
            } => {
                f.insert("app", app.clone());
                f.insert("module", module.clone());
                if let Some(e) = exception_code {
                    f.insert("exception_code", e.clone());
                }
            }
            IncidentKind::AppHang { app } => {
                f.insert("app", app.clone());
            }
            IncidentKind::WerReport { event_name, p1 } => {
                f.insert("event_name", event_name.clone());
                if let Some(p) = p1 {
                    f.insert("p1", p.clone());
                }
            }
            IncidentKind::GpuTdr { driver } => {
                f.insert("driver", driver.clone());
            }
            IncidentKind::Whea {
                fatal,
                error_source,
                ..
            } => {
                f.insert("fatal", fatal.to_string());
                if let Some(s) = error_source {
                    f.insert("error_source", s.clone());
                }
            }
            IncidentKind::Wake {
                source,
                wake_source_type,
                wake_timer_owner,
                ..
            } => {
                f.insert("wake_source", source.clone().unwrap_or_default());
                if let Some(st) = wake_source_type {
                    f.insert("wake_source_type", st.clone());
                }
                if let Some(ow) = wake_timer_owner {
                    f.insert("wake_timer_owner", ow.clone());
                }
            }
            IncidentKind::DriverChange {
                device,
                driver,
                success,
                ..
            } => {
                f.insert("device", device.clone().unwrap_or_default());
                f.insert("driver", driver.clone().unwrap_or_default());
                f.insert("success", success.to_string());
            }
            IncidentKind::UpdateInstalled { title, success } => {
                f.insert("title", title.clone());
                f.insert("success", success.to_string());
            }
            IncidentKind::SleepSession {
                drips_percent,
                duration_secs,
                drain_rate_percent_per_hour,
                top_offender,
                sleep_model,
            } => {
                if let Some(v) = drips_percent {
                    f.insert("drips_percent", format!("{v:.1}"));
                }
                if let Some(v) = duration_secs {
                    f.insert("duration_secs", format!("{v:.0}"));
                }
                if let Some(v) = drain_rate_percent_per_hour {
                    f.insert("drain_rate_percent_per_hour", format!("{v:.1}"));
                }
                if let Some(v) = top_offender {
                    f.insert("top_offender", v.clone());
                }
                f.insert(
                    "sleep_model",
                    serde_json::to_value(sleep_model)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_else(|| "unknown".into()),
                );
            }
            IncidentKind::PowerRequest {
                category,
                requester_type,
                name,
                sleep_model,
            } => {
                f.insert("category", category.clone());
                f.insert("requester_type", requester_type.clone());
                f.insert("name", name.clone());
                f.insert(
                    "sleep_model",
                    serde_json::to_value(sleep_model)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_else(|| "unknown".into()),
                );
            }
            IncidentKind::WakeTimer { owner, reason } => {
                f.insert("owner", owner.clone());
                f.insert("reason", reason.clone().unwrap_or_default());
            }
            IncidentKind::WakeArmedDevice { device } => {
                f.insert("device", device.clone());
            }
            IncidentKind::SleepEnter { reason, .. }
            | IncidentKind::ModernStandbyEnter { reason }
            | IncidentKind::ModernStandbyExit { reason } => {
                f.insert("reason", reason.clone().unwrap_or_default());
            }
            IncidentKind::DirtyShutdown {
                reported_shutdown_time,
            } => {
                if let Some(t) = reported_shutdown_time {
                    f.insert("reported_shutdown_time", t.clone());
                }
            }
            IncidentKind::ResumeFromSleep => {}
        }
        f
    }
}

/// A crash and what happened right before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrashChain {
    pub id: usize,
    /// Best estimate of when the crash happened.
    pub crash_time: DateTime<Utc>,
    /// True if `crash_time` comes from a dump timestamp; false if it is the
    /// (post-reboot) Event 41 time and therefore only an upper bound.
    pub crash_time_exact: bool,
    /// The most informative crash marker (dump > bugcheck event > Event 41).
    pub anchor: usize,
    /// All crash markers that belong to this crash (41, 1001, 6008, dumps, fatal WHEA).
    pub markers: Vec<usize>,
    /// Non-marker incidents in the precursor window (default 15 min, or 25 min with boot gap).
    pub precursors: Vec<usize>,
    /// Exact precursor lookback window in minutes used for this chain.
    #[serde(default)]
    pub precursor_window_mins: i64,
    /// Actual matched occurrence timestamp inside the precursor window for each precursor ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub precursor_hit_times: BTreeMap<usize, DateTime<Utc>>,
    /// Driver installs / updates in the look-back window (default 72 h).
    pub recent_driver_changes: Vec<usize>,
}

/// Output of the rules engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub incident_ids: Vec<usize>,
    pub confidence: Confidence,
    pub tier: EvidenceTier,
    pub title: Text,
    pub explanation: Text,
    pub actions: TextList,
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

/// A check that could not run, why, and how to enable it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkippedItem {
    pub item: String,
    pub reason: Text,
    pub how_to: Text,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_date: Option<String>,
}

/// Hardware / OS summary. All fields optional: collection is best effort.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemSummary {
    pub os_name: Option<String>,
    pub os_display_version: Option<String>,
    pub os_build: Option<String>,
    pub cpu: Option<String>,
    #[serde(default)]
    pub gpus: Vec<GpuInfo>,
    pub ram_gib: Option<f64>,
    pub system_manufacturer: Option<String>,
    pub system_product: Option<String>,
    pub baseboard: Option<String>,
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub is_admin: Option<bool>,
    /// `CrashControl\CrashDumpEnabled` value (3 = small memory dump, 7 = automatic...).
    pub crash_dump_enabled: Option<u32>,
    pub minidump_count: Option<usize>,
}

/// Everything a report renders.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub generated_at: DateTime<Utc>,
    pub window_days: i64,
    pub system: Option<SystemSummary>,
    pub incidents: Vec<Incident>,
    pub chains: Vec<CrashChain>,
    pub findings: Vec<Finding>,
    pub dumps: Vec<DumpAnalysis>,
    pub wake: Option<WakeDiagnosis>,
    pub skipped: Vec<SkippedItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub fixes: Vec<FixAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction: Option<RedactionAudit>,
}

impl DiagnosticBundle {
    pub fn incident(&self, id: usize) -> Option<&Incident> {
        self.incidents.iter().find(|i| i.id == id)
    }
}
