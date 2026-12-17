//! Parser for `powercfg /sleepstudy` HTML reports.
//!
//! The report embeds its data as a JavaScript object literal in a `<script>`
//! block (commonly `var LocalSprData = {...};`). Microsoft does not document that
//! schema and it has changed between Windows releases, so this parser is
//! **heuristic and tolerant** by design:
//!
//! 1. locate the embedded JSON (named variable first, then the largest JSON
//!    object assigned in any script);
//! 2. walk it and treat any object that has a duration-like key plus a DRIPS /
//!    low-power / energy / offender key as a session;
//! 3. read offenders from arrays whose key mentions offender/blocker/activator.
//!
//! Status: validated only against the synthetic fixture in
//! `tests/fixtures/sleepstudy/`. Field names must be confirmed against real
//! Windows 11 reports (see `docs/VERIFY_ON_WINDOWS.md`).

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

static OBJ_ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"=\s*\{").unwrap());

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Offender {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_secs: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SleepSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    /// Hardware DRIPS residency (% of the session in the deepest idle state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drips_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_drips_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub energy_drain_mwh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_rate_percent_per_hour: Option<f64>,
    #[serde(default)]
    pub offenders: Vec<Offender>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SleepStudyReport {
    pub sessions: Vec<SleepSession>,
    pub top_offenders: Vec<Offender>,
    pub parse_method: String,
    pub warnings: Vec<String>,
}

/// Find the balanced `{...}` starting at `start` (which must point at `{`),
/// skipping braces inside string literals.
fn balanced_object(s: &str, start: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    let (mut depth, mut in_str, mut esc, mut quote) = (0i32, false, false, b'"');
    for (i, &c) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == quote {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' | b'\'' => {
                in_str = true;
                quote = c;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Extract the embedded data object from the report HTML.
pub fn extract_embedded_json(html: &str) -> Option<(Value, String)> {
    for var in ["LocalSprData", "SprData", "sleepStudyData"] {
        let mut search_from = 0usize;
        while let Some(rel_var) = html[search_from..].find(var) {
            let pos = search_from + rel_var;
            let after_var = pos + var.len();
            search_from = after_var;
            // Require `var = {` (optional whitespace), skipping references like `if (LocalSprData) {`.
            let rest = html[after_var..].trim_start();
            let Some(after_eq) = rest.strip_prefix('=') else {
                continue;
            };
            let after_eq_trim = after_eq.trim_start();
            if !after_eq_trim.starts_with('{') {
                continue;
            }
            let brace_offset = html.len() - after_eq_trim.len();
            if let Some(obj) = balanced_object(html, brace_offset) {
                if let Ok(v) = serde_json::from_str::<Value>(obj) {
                    return Some((v, format!("embedded variable {var}")));
                }
            }
        }
    }
    // Fallback: largest object literal assigned with `= {` (any whitespace) that parses as JSON.
    let mut best: Option<Value> = None;
    let mut best_len = 0;
    let mut from = 0;
    while let Some(m) = OBJ_ASSIGN.find_at(html, from) {
        let brace = m.end() - 1;
        if let Some(obj) = balanced_object(html, brace) {
            if obj.len() > best_len {
                if let Ok(v) = serde_json::from_str::<Value>(obj) {
                    best_len = obj.len();
                    best = Some(v);
                }
            }
            from = brace + obj.len();
        } else {
            from = brace + 1;
        }
    }
    best.map(|v| (v, "largest embedded object literal".to_string()))
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().trim_end_matches('%').trim().parse().ok(),
        _ => None,
    }
}

fn key_has(k: &str, needles: &[&str]) -> bool {
    let l = k.to_ascii_lowercase();
    needles.iter().any(|n| l.contains(n))
}

static ISO_DUR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^P(?:(\d+(?:\.\d+)?)D)?(?:T(?:(\d+(?:\.\d+)?)H)?(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)S)?)?$")
        .unwrap()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeUnit {
    Seconds,
    Milliseconds,
    Microseconds,
    Ticks100Ns,
    Nanoseconds,
    Unknown,
}

fn parse_iso_duration(s: &str) -> Option<f64> {
    let t = s.trim();
    if !t.starts_with('P') && !t.starts_with('p') {
        return None;
    }
    let c = ISO_DUR.captures(t)?;
    if c.get(1).is_none() && c.get(2).is_none() && c.get(3).is_none() && c.get(4).is_none() {
        return None;
    }
    let d: f64 = c
        .get(1)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0.0);
    let h: f64 = c
        .get(2)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0.0);
    let m: f64 = c
        .get(3)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0.0);
    let s: f64 = c
        .get(4)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0.0);
    Some(d * 86400.0 + h * 3600.0 + m * 60.0 + s)
}

fn explicit_unit(key: &str) -> TimeUnit {
    let l = key.to_ascii_lowercase();
    if l.contains("100ns") || l.contains("tick") {
        TimeUnit::Ticks100Ns
    } else if l.ends_with("ns") {
        TimeUnit::Nanoseconds
    } else if l.ends_with("us") || l.contains("micro") {
        TimeUnit::Microseconds
    } else if l.ends_with("ms") || l.contains("milli") {
        TimeUnit::Milliseconds
    } else if l.ends_with("sec") || l.ends_with("seconds") || l.ends_with("secs") {
        TimeUnit::Seconds
    } else {
        TimeUnit::Unknown
    }
}

fn scale_to_secs(v: f64, unit: TimeUnit) -> Option<f64> {
    match unit {
        TimeUnit::Seconds => Some(v),
        TimeUnit::Milliseconds => Some(v / 1e3),
        TimeUnit::Microseconds => Some(v / 1e6),
        TimeUnit::Ticks100Ns => Some(v / 1e7),
        TimeUnit::Nanoseconds => Some(v / 1e9),
        TimeUnit::Unknown => None,
    }
}

/// Parse a duration value (either numeric or ISO-8601 `PT...`) using explicit key suffix
/// or a schema-specific default unit (`html_default` = Microseconds for Win11 `energy.dll.mui`
/// `Duration`, Ticks100Ns for `Info.*LowPowerStateTime` / XML `ScenarioInstance`).
fn parse_duration_val(
    key: &str,
    v: &Value,
    default_unit: TimeUnit,
    warnings: &mut Vec<String>,
) -> Option<(f64, TimeUnit)> {
    if let Value::String(s) = v {
        if let Some(secs) = parse_iso_duration(s) {
            return Some((secs, TimeUnit::Seconds));
        }
    }
    let x = num(v)?;
    if x < 0.0 {
        return None;
    }
    let exp = explicit_unit(key);
    let unit = if exp != TimeUnit::Unknown {
        exp
    } else {
        default_unit
    };
    if let Some(secs) = scale_to_secs(x, unit) {
        Some((secs, unit))
    } else {
        let w = format!("duration key {key:?} has unknown unit; skipped derived ratio");
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        None
    }
}

fn parse_duration_str(
    key: &str,
    raw: &str,
    default_unit: TimeUnit,
    warnings: &mut Vec<String>,
) -> Option<(f64, TimeUnit)> {
    if let Some(secs) = parse_iso_duration(raw) {
        return Some((secs, TimeUnit::Seconds));
    }
    let x: f64 = raw.trim().parse().ok()?;
    if x < 0.0 {
        return None;
    }
    let exp = explicit_unit(key);
    let unit = if exp != TimeUnit::Unknown {
        exp
    } else {
        default_unit
    };
    if let Some(secs) = scale_to_secs(x, unit) {
        Some((secs, unit))
    } else {
        let w = format!("duration key {key:?} has unknown unit; skipped derived ratio");
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        None
    }
}

/// True for SleepStudy sessions representing sleep / standby / screen-off / hibernate.
/// Follows Windows 11 `energy.dll.mui` ScenarioInstance Type codes:
/// 0 = Active, 1 = Screen Off, 2/3/4 = Standby/Modern Standby/Sleep, 5 = Hibernate,
/// 6/7 = Shutdown, 9/10 = Abnormal Shutdown / BugCheck.
pub fn is_sleep_like(s: &SleepSession) -> bool {
    match &s.kind {
        None => true,
        Some(k) => {
            let t = k.trim();
            if let Ok(code) = t.parse::<i64>() {
                return matches!(code, 1..=5);
            }
            let l = t.to_ascii_lowercase();
            !((l.contains("active") && !l.contains("inactive"))
                || l.contains("screen on")
                || l.contains("shutdown")
                || l.contains("shut down")
                || l.contains("abnormal")
                || l.contains("bugcheck")
                || l.contains("crash")
                || l == "off"
                || l == "power off")
        }
    }
}

fn percent(key: &str, v: f64) -> f64 {
    if key_has(key, &["ratio", "fraction"]) && v <= 1.0 {
        v * 100.0
    } else {
        v
    }
}

fn lookup_ci<'a>(o: &'a Map<String, Value>, names: &[&str]) -> Option<(&'a str, &'a Value)> {
    for &want in names {
        if let Some((k, v)) = o.iter().find(|(k, _)| k.eq_ignore_ascii_case(want)) {
            return Some((k.as_str(), v));
        }
    }
    None
}

/// Extract key-value pairs from Windows 11 HTML `Metadata.Values` (supports both
/// `[{"Key": "...", "Value": ...}]` arrays and `{"Info.HwLowPowerStateTime": ...}` objects).
fn collect_metadata_values(o: &Map<String, Value>) -> Vec<(String, Value)> {
    let mut pairs = Vec::new();
    let Some((_, meta_v)) = lookup_ci(o, &["Metadata", "MetaData"]) else {
        return pairs;
    };
    let Some(meta_obj) = meta_v.as_object() else {
        return pairs;
    };
    let target = lookup_ci(meta_obj, &["Values", "Items"])
        .map(|(_, v)| v)
        .unwrap_or(meta_v);
    match target {
        Value::Object(m) => {
            for (k, v) in m {
                pairs.push((k.clone(), v.clone()));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    let key = lookup_ci(obj, &["Key", "Name", "FriendlyName", "Id"])
                        .and_then(|(_, v)| v.as_str());
                    let val = lookup_ci(obj, &["Value", "Data"]).map(|(_, v)| v.clone());
                    if let (Some(k), Some(v)) = (key, val) {
                        pairs.push((k.to_string(), v));
                    }
                }
            }
        }
        _ => {}
    }
    pairs
}

fn find_meta<'a>(meta: &'a [(String, Value)], names: &[&str]) -> Option<(&'a str, &'a Value)> {
    for &want in names {
        if let Some((k, v)) = meta.iter().find(|(k, _)| k.eq_ignore_ascii_case(want)) {
            return Some((k.as_str(), v));
        }
    }
    None
}

fn parse_offender(o: &Map<String, Value>, default_time_unit: TimeUnit) -> Option<Offender> {
    let name = lookup_ci(
        o,
        &[
            "Name",
            "FriendlyName",
            "ComponentName",
            "Component",
            "Description",
            "Id",
        ],
    )
    .and_then(|(_, v)| v.as_str())?
    .trim()
    .to_string();
    if name.is_empty() {
        return None;
    }
    let mut off = Offender {
        name,
        ..Default::default()
    };
    if let Some((_, v)) = lookup_ci(o, &["Type", "Category", "Kind"]) {
        off.kind = v.as_str().map(String::from);
    }
    if let Some((_, v)) = lookup_ci(o, &["ActivePercent", "ActiveTimePercent", "Percent", "Pct"]) {
        off.active_percent = num(v);
    }
    if let Some((k, v)) = lookup_ci(
        o,
        &[
            "ActiveTimeSeconds",
            "ActiveSeconds",
            "ActiveTimeMs",
            "ActiveTimeUs",
            "ActiveTime100ns",
            "ActiveTime",
            "Duration",
        ],
    ) {
        let mut w = Vec::new();
        if let Some((secs, _)) = parse_duration_val(k, v, default_time_unit, &mut w) {
            off.active_secs = Some(secs);
        }
    }
    Some(off)
}

fn bool_val(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|x| x != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn as_session(
    o: &Map<String, Value>,
    root_full_charge: Option<f64>,
    warnings: &mut Vec<String>,
) -> Option<SleepSession> {
    let (dur_key, dur_val) = lookup_ci(
        o,
        &[
            "DurationSeconds",
            "DurationSecs",
            "DurationMs",
            "DurationUs",
            "Duration100ns",
            "Duration",
        ],
    )?;
    // Real Win11 `energy.dll.mui` HTML encodes bare `Duration` in microseconds (`FormatDuration` / 1e6).
    let (dur_secs, dur_unit) =
        parse_duration_val(dur_key, dur_val, TimeUnit::Microseconds, warnings)?;

    let meta = collect_metadata_values(o);
    let mut s = SleepSession {
        duration_secs: Some(dur_secs),
        start: lookup_ci(
            o,
            &[
                "EntryTimestampLocal",
                "EntryTimestamp",
                "StartTimeLocal",
                "StartTime",
                "StartTimestamp",
            ],
        )
        .and_then(|(_, v)| v.as_str())
        .map(String::from),
        kind: lookup_ci(o, &["Type", "SessionType", "State"]).and_then(|(_, v)| {
            v.as_str()
                .map(String::from)
                .or_else(|| num(v).map(|n| format!("{n:.0}")))
        }),
        ..Default::default()
    };

    let mut relevant = !meta.is_empty() || s.kind.is_some();

    // 1. Hardware & Software DRIPS percent (explicit percentage keys first, priority-ordered).
    if let Some((k, v)) = lookup_ci(
        o,
        &[
            "HwDripsPercent",
            "HardwareDripsPercent",
            "DripsPercent",
            "LowPowerStateTimePercent",
        ],
    ) {
        if let Some(x) = num(v) {
            relevant = true;
            s.drips_percent = Some(percent(k, x));
        }
    }
    if let Some((k, v)) = lookup_ci(o, &["SwDripsPercent", "SoftwareDripsPercent"]) {
        if let Some(x) = num(v) {
            relevant = true;
            s.sw_drips_percent = Some(percent(k, x));
        }
    }

    // 2. Hardware & Software LowPowerStateTime (from Metadata.Values or flat fields).
    // In Win11 `energy.dll.mui`, Info.HwLowPowerStateTime / Info.SwLowPowerStateTime are 100ns ticks
    // (`100 * lowPower / Duration_us / 10 == (lowPower / 1e7) / (Duration_us / 1e6) * 100`).
    let hw_lp = find_meta(
        &meta,
        &[
            "Info.HwLowPowerStateTime",
            "HwLowPowerStateTime",
            "Info.LowPowerStateTime",
            "LowPowerStateTime",
        ],
    )
    .or_else(|| {
        lookup_ci(
            o,
            &[
                "HwLowPowerStateTime100ns",
                "HwLowPowerStateTime",
                "HwDripsTime100ns",
                "HwDripsTime",
                "LowPowerStateTime100ns",
                "LowPowerStateTime",
                "LowPowerTime",
                "DripsTime",
            ],
        )
    });
    if s.drips_percent.is_none() {
        if let Some((k, v)) = hw_lp {
            relevant = true;
            if let Some((lp_secs, _)) = parse_duration_val(k, v, TimeUnit::Ticks100Ns, warnings) {
                if dur_secs > 0.0 && lp_secs <= dur_secs * 1.02 {
                    s.drips_percent = Some((lp_secs / dur_secs * 100.0).clamp(0.0, 100.0));
                } else if dur_secs > 0.0 {
                    let w = format!(
                        "SleepStudy HW low-power time ({lp_secs:.1}s) exceeded session duration ({dur_secs:.1}s); omitted DRIPS%"
                    );
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
            }
        }
    }

    let sw_lp =
        find_meta(&meta, &["Info.SwLowPowerStateTime", "SwLowPowerStateTime"]).or_else(|| {
            lookup_ci(
                o,
                &[
                    "SwLowPowerStateTime100ns",
                    "SwLowPowerStateTime",
                    "SwDripsTime",
                ],
            )
        });
    if s.sw_drips_percent.is_none() {
        if let Some((k, v)) = sw_lp {
            relevant = true;
            if let Some((lp_secs, _)) = parse_duration_val(k, v, TimeUnit::Ticks100Ns, warnings) {
                if dur_secs > 0.0 && lp_secs <= dur_secs * 1.02 {
                    s.sw_drips_percent = Some((lp_secs / dur_secs * 100.0).clamp(0.0, 100.0));
                }
            }
        }
    }

    // 3. Battery drain (explicit drain keys OR Win11 entry/exit remaining capacity with AC/battery check).
    let on_ac = lookup_ci(o, &["OnAc", "AcOnline", "EntryOnAc"])
        .or_else(|| find_meta(&meta, &["Info.OnAc", "OnAc"]))
        .and_then(|(_, v)| bool_val(v));
    let exit_on_ac = lookup_ci(o, &["ExitOnAc"]).and_then(|(_, v)| bool_val(v));
    let entry_batt_cnt =
        lookup_ci(o, &["EntryBatteryCount", "BatteryCountAtStart"]).and_then(|(_, v)| num(v));
    let exit_batt_cnt =
        lookup_ci(o, &["ExitBatteryCount", "BatteryCountAtEnd"]).and_then(|(_, v)| num(v));
    let batt_consistent = match (entry_batt_cnt, exit_batt_cnt) {
        (Some(a), Some(b)) => (a - b).abs() < 0.01 && a > 0.0,
        _ => true,
    };

    if let Some((k, v)) = lookup_ci(
        o,
        &[
            "EnergyDrainMWh",
            "EnergyDrain",
            "DischargedEnergy",
            "BatteryDrain",
            "EnergyChange",
        ],
    ) {
        if let Some(x) = num(v) {
            relevant = true;
            if key_has(k, &["change"]) {
                // Negative EnergyChange means battery discharged; positive means charged.
                if x < 0.0 && on_ac != Some(true) {
                    s.energy_drain_mwh = Some(-x);
                }
            } else {
                s.energy_drain_mwh = Some(x.abs());
            }
        }
    } else if on_ac != Some(true) && exit_on_ac != Some(true) && batt_consistent {
        let entry_cap = lookup_ci(
            o,
            &[
                "EntryRemainingCapacity",
                "EntryBatteryCapacity",
                "BatteryRemainingCapacityAtStart",
                "StartRemainingCapacity",
                "EntryEnergy",
            ],
        )
        .or_else(|| {
            find_meta(
                &meta,
                &[
                    "Info.EntryRemainingCapacity",
                    "Info.EntryBatteryCapacity",
                    "EntryRemainingCapacity",
                ],
            )
        })
        .and_then(|(_, v)| num(v));
        let exit_cap = lookup_ci(
            o,
            &[
                "ExitRemainingCapacity",
                "ExitBatteryCapacity",
                "BatteryRemainingCapacityAtEnd",
                "EndRemainingCapacity",
                "ExitEnergy",
            ],
        )
        .or_else(|| {
            find_meta(
                &meta,
                &[
                    "Info.ExitRemainingCapacity",
                    "Info.ExitBatteryCapacity",
                    "ExitRemainingCapacity",
                ],
            )
        })
        .and_then(|(_, v)| num(v));
        if let (Some(en), Some(ex)) = (entry_cap, exit_cap) {
            relevant = true;
            if en > ex && en > 0.0 {
                s.energy_drain_mwh = Some(en - ex);
            }
        }
    }

    let full_charge = lookup_ci(
        o,
        &[
            "FullChargeCapacity",
            "EntryFullChargeCapacity",
            "ExitFullChargeCapacity",
            "BatteryFullChargeCapacityAtStart",
            "StartFullChargeCapacity",
        ],
    )
    .or_else(|| find_meta(&meta, &["Info.FullChargeCapacity", "FullChargeCapacity"]))
    .and_then(|(_, v)| num(v))
    .or(root_full_charge);

    // 4. Explicit blockers / offenders first; only fall back to generic activators if absent.
    let offender_arr = lookup_ci(
        o,
        &[
            "TopBlockers",
            "TopOffenders",
            "Blockers",
            "Offenders",
            "TopComponents",
        ],
    )
    .or_else(|| lookup_ci(o, &["Activators"]))
    .and_then(|(_, v)| v.as_array());
    if let Some(items) = offender_arr {
        relevant = true;
        s.offenders = items
            .iter()
            .filter_map(|i| i.as_object())
            .filter_map(|obj| parse_offender(obj, dur_unit))
            .collect();
    }

    if !relevant {
        return None;
    }
    if let (Some(e), Some(fc), Some(d)) = (s.energy_drain_mwh, full_charge, s.duration_secs) {
        if fc > 0.0 && d > 0.0 {
            s.drain_rate_percent_per_hour = Some(e / fc * 100.0 / (d / 3600.0));
        }
    }
    Some(s)
}

fn find_root_full_charge(v: &Value) -> Option<f64> {
    let obj = v.as_object()?;
    if let Some((_, b)) = lookup_ci(obj, &["Battery", "Batteries"]) {
        if let Some(bo) = b.as_object() {
            if let Some((_, fc)) = lookup_ci(bo, &["FullChargeCapacity", "DesignCapacity"]) {
                return num(fc);
            }
        } else if let Some(arr) = b.as_array() {
            let sum: f64 = arr
                .iter()
                .filter_map(|i| i.as_object())
                .filter_map(|bo| {
                    lookup_ci(bo, &["FullChargeCapacity", "DesignCapacity"])
                        .and_then(|(_, fc)| num(fc))
                })
                .sum();
            if sum > 0.0 {
                return Some(sum);
            }
        }
    }
    None
}

fn walk(
    v: &Value,
    root_full_charge: Option<f64>,
    out: &mut Vec<SleepSession>,
    warnings: &mut Vec<String>,
) {
    match v {
        Value::Object(o) => {
            if let Some(s) = as_session(o, root_full_charge, warnings) {
                out.push(s);
                return;
            }
            for child in o.values() {
                walk(child, root_full_charge, out, warnings);
            }
        }
        Value::Array(a) => {
            for child in a {
                walk(child, root_full_charge, out, warnings);
            }
        }
        _ => {}
    }
}

/// Aggregate offenders strictly across sleep-like sessions (never Active / Shutdown sessions).
pub(crate) fn aggregate_sleep_sessions(sessions: &[SleepSession]) -> Vec<Offender> {
    let mut agg: Vec<(Offender, usize)> = Vec::new();
    for s in sessions.iter().filter(|s| is_sleep_like(s)) {
        for o in &s.offenders {
            match agg
                .iter_mut()
                .find(|(a, _)| a.name.eq_ignore_ascii_case(&o.name))
            {
                Some((a, n)) => {
                    *n += 1;
                    a.active_secs = match (a.active_secs, o.active_secs) {
                        (Some(x), Some(y)) => Some(x + y),
                        (x, y) => x.or(y),
                    };
                    a.active_percent = match (a.active_percent, o.active_percent) {
                        (Some(x), Some(y)) => Some(x.max(y)),
                        (x, y) => x.or(y),
                    };
                }
                None => agg.push((o.clone(), 1)),
            }
        }
    }
    agg.sort_by(|(a, na), (b, nb)| {
        nb.cmp(na)
            .then(
                b.active_secs
                    .unwrap_or(0.0)
                    .total_cmp(&a.active_secs.unwrap_or(0.0)),
            )
            .then(
                b.active_percent
                    .unwrap_or(0.0)
                    .total_cmp(&a.active_percent.unwrap_or(0.0)),
            )
    });
    agg.into_iter().map(|(o, _)| o).take(10).collect()
}

/// Parse a `powercfg /sleepstudy /xml` report.
pub fn parse_sleepstudy_xml(xml: &str) -> SleepStudyReport {
    let mut report = SleepStudyReport {
        parse_method: "SleepStudy XML".into(),
        ..Default::default()
    };
    let doc = match roxmltree::Document::parse(xml) {
        Ok(d) => d,
        Err(e) => {
            report
                .warnings
                .push(format!("failed to parse SleepStudy XML: {e}"));
            return report;
        }
    };
    // Priority-ordered lookup: iterate `names` in the outer loop so attribute order
    // inside the XML element never changes which field wins (e.g. HwLowPowerStateTime
    // always takes precedence over generic LowPowerStateTime).
    let attr_or_child = |node: roxmltree::Node, names: &[&str]| -> Option<(String, String)> {
        for &want in names {
            for a in node.attributes() {
                if a.name().eq_ignore_ascii_case(want) {
                    let val = a.value().trim().to_string();
                    if !val.is_empty() {
                        return Some((a.name().to_string(), val));
                    }
                }
            }
            for c in node.children().filter(|c| c.is_element()) {
                if c.tag_name().name().eq_ignore_ascii_case(want) {
                    let txt = c.text().unwrap_or_default().trim().to_string();
                    if !txt.is_empty() {
                        return Some((c.tag_name().name().to_string(), txt));
                    }
                }
            }
        }
        None
    };

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if !(tag.eq_ignore_ascii_case("ScenarioInstance")
            || tag.eq_ignore_ascii_case("SleepSession")
            || tag.eq_ignore_ascii_case("Session"))
        {
            continue;
        }
        let Some((dur_k, dur_v)) = attr_or_child(
            node,
            &[
                "DurationSeconds",
                "DurationSecs",
                "DurationMs",
                "DurationUs",
                "Duration100ns",
                "Duration",
            ],
        ) else {
            continue;
        };
        let dur_explicit = explicit_unit(&dur_k);
        let Some((dur_s, dur_unit)) =
            parse_duration_str(&dur_k, &dur_v, TimeUnit::Ticks100Ns, &mut report.warnings)
        else {
            continue;
        };
        let mut sess = SleepSession {
            duration_secs: Some(dur_s),
            start: attr_or_child(
                node,
                &[
                    "EntryTimestampLocal",
                    "EntryTimestamp",
                    "StartTimeLocal",
                    "StartTime",
                ],
            )
            .map(|(_, v)| v),
            kind: attr_or_child(node, &["Type", "SessionType", "State", "Name"]).map(|(_, v)| v),
            ..Default::default()
        };

        // Hardware DRIPS: explicit percentage first, then HwLowPowerStateTime before generic LowPowerStateTime.
        if let Some((k, v)) = attr_or_child(
            node,
            &[
                "HwDripsPercent",
                "HardwareDripsPercent",
                "DripsPercent",
                "LowPowerStateTimePercent",
            ],
        ) {
            if let Ok(x) = v.trim_end_matches('%').trim().parse::<f64>() {
                sess.drips_percent = Some(percent(&k, x));
            }
        } else if let Some((k, v)) = attr_or_child(
            node,
            &[
                "HwLowPowerStateTime100ns",
                "HwLowPowerStateTime",
                "HwDripsTime",
                "LowPowerStateTime100ns",
                "LowPowerStateTime",
                "DripsTime",
            ],
        ) {
            let lp_explicit = explicit_unit(&k);
            // If duration had an explicit unit (or ISO) while low-power time has none, refuse to guess.
            if (dur_explicit != TimeUnit::Unknown || parse_iso_duration(&dur_v).is_some())
                && lp_explicit == TimeUnit::Unknown
                && parse_iso_duration(&v).is_none()
            {
                let w = format!(
                    "SleepStudy XML {k:?} has no explicit unit while {dur_k:?} does; skipped DRIPS% derivation"
                );
                if !report.warnings.contains(&w) {
                    report.warnings.push(w);
                }
            } else if let Some((lp_s, _)) =
                parse_duration_str(&k, &v, dur_unit, &mut report.warnings)
            {
                if dur_s > 0.0 && lp_s <= dur_s * 1.02 {
                    sess.drips_percent = Some((lp_s / dur_s * 100.0).clamp(0.0, 100.0));
                }
            }
        }

        // Software DRIPS read independently.
        if let Some((k, v)) = attr_or_child(node, &["SwDripsPercent", "SoftwareDripsPercent"]) {
            if let Ok(x) = v.trim_end_matches('%').trim().parse::<f64>() {
                sess.sw_drips_percent = Some(percent(&k, x));
            }
        } else if let Some((k, v)) = attr_or_child(
            node,
            &[
                "SwLowPowerStateTime100ns",
                "SwLowPowerStateTime",
                "SwDripsTime",
            ],
        ) {
            if let Some((sw_s, _)) = parse_duration_str(&k, &v, dur_unit, &mut report.warnings) {
                if dur_s > 0.0 && sw_s <= dur_s * 1.02 {
                    sess.sw_drips_percent = Some((sw_s / dur_s * 100.0).clamp(0.0, 100.0));
                }
            }
        }

        let on_ac = attr_or_child(node, &["OnAc", "AcOnline", "EntryOnAc"])
            .map(|(_, v)| v.eq_ignore_ascii_case("true") || v == "1");
        if let Some((k, v)) = attr_or_child(
            node,
            &[
                "EnergyDrainMWh",
                "EnergyDrain",
                "DischargedEnergy",
                "EnergyChange",
            ],
        ) {
            if let Ok(x) = v.parse::<f64>() {
                if key_has(&k, &["change"]) {
                    if x < 0.0 && on_ac != Some(true) {
                        sess.energy_drain_mwh = Some(-x);
                    }
                } else {
                    sess.energy_drain_mwh = Some(x.abs());
                }
            }
        } else if on_ac != Some(true) {
            let entry_cap = attr_or_child(
                node,
                &[
                    "EntryRemainingCapacity",
                    "EntryBatteryCapacity",
                    "StartRemainingCapacity",
                ],
            )
            .and_then(|(_, v)| v.parse::<f64>().ok());
            let exit_cap = attr_or_child(
                node,
                &[
                    "ExitRemainingCapacity",
                    "ExitBatteryCapacity",
                    "EndRemainingCapacity",
                ],
            )
            .and_then(|(_, v)| v.parse::<f64>().ok());
            if let (Some(en), Some(ex)) = (entry_cap, exit_cap) {
                if en > ex && en > 0.0 {
                    sess.energy_drain_mwh = Some(en - ex);
                }
            }
        }

        if let (Some(e), Some((_, fc_s))) = (
            sess.energy_drain_mwh,
            attr_or_child(
                node,
                &[
                    "FullChargeCapacity",
                    "EntryFullChargeCapacity",
                    "StartFullChargeCapacity",
                ],
            ),
        ) {
            if let Ok(fc) = fc_s.parse::<f64>() {
                if fc > 0.0 && dur_s > 0.0 {
                    sess.drain_rate_percent_per_hour = Some(e / fc * 100.0 / (dur_s / 3600.0));
                }
            }
        }

        // Collect explicit TopBlocker/TopOffender/Blocker/Offender elements first;
        // only fall back to generic Activator elements if no explicit blockers are present.
        let mut explicit_blockers = Vec::new();
        let mut fallback_activators = Vec::new();
        for desc in node.descendants().filter(|n| n.is_element()) {
            let dt = desc.tag_name().name();
            let is_blocker = dt.eq_ignore_ascii_case("TopBlocker")
                || dt.eq_ignore_ascii_case("TopOffender")
                || dt.eq_ignore_ascii_case("Offender")
                || dt.eq_ignore_ascii_case("Blocker");
            let is_activator = dt.eq_ignore_ascii_case("Activator");
            if !is_blocker && !is_activator {
                continue;
            }
            let Some((_, name)) = attr_or_child(
                desc,
                &[
                    "Name",
                    "FriendlyName",
                    "ComponentName",
                    "Component",
                    "Description",
                    "Id",
                ],
            ) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let active_percent =
                attr_or_child(desc, &["ActivePercent", "ActiveTimePercent", "Percent"])
                    .and_then(|(_, v)| v.trim_end_matches('%').trim().parse::<f64>().ok());
            let active_secs = attr_or_child(
                desc,
                &[
                    "ActiveTimeSeconds",
                    "ActiveTimeMs",
                    "ActiveTimeUs",
                    "ActiveTime100ns",
                    "ActiveTime",
                    "Duration",
                ],
            )
            .and_then(|(k, v)| {
                let mut w = Vec::new();
                parse_duration_str(&k, &v, dur_unit, &mut w).map(|(s, _)| s)
            });
            let kind = attr_or_child(desc, &["Type", "Category", "Kind"]).map(|(_, v)| v);
            let off = Offender {
                name,
                kind,
                active_percent,
                active_secs,
            };
            if is_blocker {
                explicit_blockers.push(off);
            } else {
                fallback_activators.push(off);
            }
        }
        sess.offenders = if !explicit_blockers.is_empty() {
            explicit_blockers
        } else {
            fallback_activators
        };
        report.sessions.push(sess);
    }
    if report.sessions.is_empty() {
        report
            .warnings
            .push("SleepStudy XML parsed but no ScenarioInstance sessions were found".into());
    }
    report.top_offenders = aggregate_sleep_sessions(&report.sessions);
    report
}

/// Auto-detect SleepStudy XML (`powercfg /sleepstudy /xml`) vs HTML and parse it.
pub fn parse_sleepstudy(text: &str) -> SleepStudyReport {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with("<?xml")
        || trimmed.starts_with("<SleepStudy")
        || trimmed.starts_with("<SystemPowerReport")
    {
        parse_sleepstudy_xml(trimmed)
    } else {
        parse_sleepstudy_html(text)
    }
}

/// Parse a SleepStudy HTML report.
pub fn parse_sleepstudy_html(html: &str) -> SleepStudyReport {
    let mut report = SleepStudyReport::default();
    match extract_embedded_json(html) {
        Some((value, method)) => {
            report.parse_method = method;
            let root_fc = find_root_full_charge(&value);
            walk(&value, root_fc, &mut report.sessions, &mut report.warnings);
            if report.sessions.is_empty() {
                report.warnings.push("embedded data found but no session-like objects recognized; the report schema may have changed".into());
            }
        }
        None => {
            report.parse_method = "none".into();
            report
                .warnings
                .push("no embedded JSON data found in the SleepStudy report".into());
        }
    }
    report.top_offenders = aggregate_sleep_sessions(&report.sessions);
    report
}
