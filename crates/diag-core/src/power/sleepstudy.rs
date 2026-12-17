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

/// Convert a duration value to seconds based on the key's unit suffix.
/// Bare `Duration` / `LowPowerStateTime` fields in real Windows SleepStudy data
/// are encoded in 100-nanosecond ticks (1 s = 10_000_000 ticks).
fn duration_secs(key: &str, v: f64, warnings: &mut Vec<String>) -> f64 {
    let l = key.to_ascii_lowercase();
    if l.contains("100ns") || l.contains("tick") {
        v / 1e7
    } else if l.ends_with("ns") {
        v / 1e9
    } else if l.ends_with("ms") || l.contains("milli") {
        v / 1e3
    } else if l.ends_with("us") || l.contains("micro") {
        v / 1e6
    } else if l.ends_with("sec") || l.ends_with("seconds") || l.ends_with("secs") {
        v
    } else if v >= 10_000_000.0 {
        // Real SleepStudy uses 100ns FILETIME ticks on unitless keys like "Duration".
        let w = format!("unitless duration key {key:?} ({v:.0}) treated as 100ns ticks");
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        v / 1e7
    } else {
        if !l.ends_with('s') {
            let w = format!("duration key {key:?} has no unit; assumed seconds");
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        v
    }
}

fn percent(key: &str, v: f64) -> f64 {
    if key_has(key, &["ratio", "fraction"]) && v <= 1.0 {
        v * 100.0
    } else {
        v
    }
}

fn parse_offender(o: &Map<String, Value>) -> Option<Offender> {
    let name = [
        "Name",
        "FriendlyName",
        "Component",
        "ComponentName",
        "Description",
        "Id",
    ]
    .iter()
    .find_map(|k| {
        o.iter()
            .find(|(kk, _)| kk.eq_ignore_ascii_case(k))
            .and_then(|(_, v)| v.as_str())
    })?
    .trim()
    .to_string();
    if name.is_empty() {
        return None;
    }
    let mut off = Offender {
        name,
        ..Default::default()
    };
    for (k, v) in o {
        if key_has(k, &["type", "category", "kind"]) {
            off.kind = v.as_str().map(String::from);
        } else if key_has(k, &["percent", "pct"]) {
            off.active_percent = num(v);
        } else if key_has(k, &["activetime", "active_time", "duration", "activesec"]) {
            if let Some(x) = num(v) {
                let mut w = Vec::new();
                off.active_secs = Some(duration_secs(k, x, &mut w));
            }
        }
    }
    Some(off)
}

fn as_session(o: &Map<String, Value>, warnings: &mut Vec<String>) -> Option<SleepSession> {
    let dur_key = o
        .keys()
        .find(|k| key_has(k, &["duration"]) && num(&o[*k]).is_some())?;
    let mut s = SleepSession {
        duration_secs: num(&o[dur_key]).map(|v| duration_secs(dur_key, v, warnings)),
        ..Default::default()
    };
    let mut low_power_time: Option<(String, f64)> = None;
    let mut full_charge: Option<f64> = None;
    let mut relevant = false;
    for (k, v) in o {
        if key_has(k, &["drips"]) {
            if let Some(x) = num(v) {
                relevant = true;
                if key_has(k, &["time", "duration", "tick", "ns", "ms", "us", "sec"]) {
                    if !key_has(k, &["sw", "software"]) {
                        low_power_time = Some((k.clone(), x));
                    }
                } else if key_has(k, &["sw", "software"]) {
                    s.sw_drips_percent = Some(percent(k, x));
                } else {
                    s.drips_percent = Some(percent(k, x));
                }
            }
        } else if key_has(k, &["lowpowerstatetime", "lowpowertime", "hwlowpower"]) {
            if let Some(x) = num(v) {
                relevant = true;
                low_power_time = Some((k.clone(), x));
            }
        } else if key_has(
            k,
            &[
                "energydrain",
                "energychange",
                "energy_drain",
                "dischargedenergy",
                "batterydrain",
            ],
        ) {
            if let Some(x) = num(v) {
                relevant = true;
                s.energy_drain_mwh = Some(x.abs());
            }
        } else if key_has(k, &["fullchargecapacity", "full_charge_capacity"]) {
            full_charge = num(v);
        } else if key_has(k, &["offender", "blocker", "activator", "topcomponent"]) {
            if let Value::Array(items) = v {
                relevant = true;
                s.offenders = items
                    .iter()
                    .filter_map(|i| i.as_object())
                    .filter_map(parse_offender)
                    .collect();
            }
        } else if s.start.is_none()
            && key_has(
                k,
                &["starttime", "start_time", "starttimestamp", "startlocal"],
            )
        {
            s.start = v.as_str().map(String::from);
        } else if s.kind.is_none()
            && (k.eq_ignore_ascii_case("type")
                || k.eq_ignore_ascii_case("sessiontype")
                || k.eq_ignore_ascii_case("state"))
        {
            s.kind = v
                .as_str()
                .map(String::from)
                .or_else(|| num(v).map(|n| n.to_string()));
        }
    }
    if !relevant {
        return None;
    }
    if s.drips_percent.is_none() {
        if let (Some((k, lp)), Some(d)) = (low_power_time, s.duration_secs) {
            let mut w = Vec::new();
            let lp_secs = duration_secs(&k, lp, &mut w);
            if d > 0.0 {
                s.drips_percent = Some((lp_secs / d * 100.0).clamp(0.0, 100.0));
            }
        }
    }
    if let (Some(e), Some(fc), Some(d)) = (s.energy_drain_mwh, full_charge, s.duration_secs) {
        if fc > 0.0 && d > 0.0 {
            s.drain_rate_percent_per_hour = Some(e / fc * 100.0 / (d / 3600.0));
        }
    }
    Some(s)
}

fn walk(v: &Value, out: &mut Vec<SleepSession>, warnings: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            if let Some(s) = as_session(o, warnings) {
                out.push(s);
                return;
            }
            for child in o.values() {
                walk(child, out, warnings);
            }
        }
        Value::Array(a) => {
            for child in a {
                walk(child, out, warnings);
            }
        }
        _ => {}
    }
}

/// Aggregate offenders across sessions (by name; sums active seconds, keeps max percent).
fn aggregate(sessions: &[SleepSession]) -> Vec<Offender> {
    let mut agg: Vec<(Offender, usize)> = Vec::new();
    for s in sessions {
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
    let attr_or_child = |node: roxmltree::Node, names: &[&str]| -> Option<(String, String)> {
        for a in node.attributes() {
            if names.iter().any(|n| a.name().eq_ignore_ascii_case(n)) {
                return Some((a.name().to_string(), a.value().trim().to_string()));
            }
        }
        for c in node.children().filter(|c| c.is_element()) {
            let tag = c.tag_name().name();
            if names.iter().any(|n| tag.eq_ignore_ascii_case(n)) {
                let txt = c.text().unwrap_or_default().trim().to_string();
                if !txt.is_empty() {
                    return Some((tag.to_string(), txt));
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
            &["Duration", "DurationSeconds", "DurationMs", "Duration100ns"],
        ) else {
            continue;
        };
        let Ok(dur_num) = dur_v.parse::<f64>() else {
            continue;
        };
        let dur_s = duration_secs(&dur_k, dur_num, &mut report.warnings);
        let mut sess = SleepSession {
            duration_secs: Some(dur_s),
            start: attr_or_child(
                node,
                &[
                    "EntryTimestamp",
                    "EntryTimestampLocal",
                    "StartTime",
                    "StartTimeLocal",
                ],
            )
            .map(|(_, v)| v),
            kind: attr_or_child(node, &["Type", "SessionType", "State", "Name"]).map(|(_, v)| v),
            ..Default::default()
        };
        if let Some((k, v)) = attr_or_child(
            node,
            &[
                "HwDripsPercent",
                "DripsPercent",
                "HardwareDripsPercent",
                "LowPowerStateTimePercent",
            ],
        ) {
            if let Ok(x) = v.trim_end_matches('%').trim().parse::<f64>() {
                sess.drips_percent = Some(percent(&k, x));
            }
        } else if let Some((k, v)) = attr_or_child(
            node,
            &[
                "LowPowerStateTime",
                "HwLowPowerStateTime",
                "DripsTime",
                "HwDripsTime",
            ],
        ) {
            if let Ok(x) = v.parse::<f64>() {
                let mut w = Vec::new();
                let lp = duration_secs(&k, x, &mut w);
                if dur_s > 0.0 {
                    sess.drips_percent = Some((lp / dur_s * 100.0).clamp(0.0, 100.0));
                }
            }
        }
        if let Some((k, v)) = attr_or_child(node, &["SwDripsPercent", "SoftwareDripsPercent"]) {
            if let Ok(x) = v.trim_end_matches('%').trim().parse::<f64>() {
                sess.sw_drips_percent = Some(percent(&k, x));
            }
        }
        if let Some((_, v)) = attr_or_child(
            node,
            &[
                "EnergyChange",
                "EnergyDrain",
                "EnergyDrainMWh",
                "DischargedEnergy",
            ],
        ) {
            if let Ok(x) = v.parse::<f64>() {
                sess.energy_drain_mwh = Some(x.abs());
            }
        }
        if let (Some(e), Some((_, fc_s))) = (
            sess.energy_drain_mwh,
            attr_or_child(node, &["FullChargeCapacity", "StartFullChargeCapacity"]),
        ) {
            if let Ok(fc) = fc_s.parse::<f64>() {
                if fc > 0.0 && dur_s > 0.0 {
                    sess.drain_rate_percent_per_hour = Some(e / fc * 100.0 / (dur_s / 3600.0));
                }
            }
        }
        for desc in node.descendants().filter(|n| n.is_element()) {
            let dt = desc.tag_name().name();
            if !(dt.eq_ignore_ascii_case("TopOffender")
                || dt.eq_ignore_ascii_case("Offender")
                || dt.eq_ignore_ascii_case("Blocker")
                || dt.eq_ignore_ascii_case("Activator"))
            {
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
                attr_or_child(desc, &["ActivePercent", "Percent", "ActiveTimePercent"])
                    .and_then(|(_, v)| v.trim_end_matches('%').trim().parse::<f64>().ok());
            let active_secs = attr_or_child(
                desc,
                &[
                    "ActiveTime",
                    "ActiveTimeSeconds",
                    "Duration",
                    "ActiveTimeMs",
                ],
            )
            .and_then(|(k, v)| {
                let mut w = Vec::new();
                v.parse::<f64>().ok().map(|x| duration_secs(&k, x, &mut w))
            });
            let kind = attr_or_child(desc, &["Type", "Category", "Kind"]).map(|(_, v)| v);
            sess.offenders.push(Offender {
                name,
                kind,
                active_percent,
                active_secs,
            });
        }
        report.sessions.push(sess);
    }
    if report.sessions.is_empty() {
        report
            .warnings
            .push("SleepStudy XML parsed but no ScenarioInstance sessions were found".into());
    }
    report.top_offenders = aggregate(&report.sessions);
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
            walk(&value, &mut report.sessions, &mut report.warnings);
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
    report.top_offenders = aggregate(&report.sessions);
    report
}
