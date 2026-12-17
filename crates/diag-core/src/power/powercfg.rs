//! Parsers for `powercfg` text output.
//!
//! `powercfg` output is localized. These parsers key on language-neutral parts
//! (indentation structure, `[DRIVER]`/`[PROCESS]`/`[SERVICE]` tags, `S0`/`S3`
//! tokens, upper-case section headers) and fall back gracefully.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Sleep states reported by `powercfg /a` (or `GetPwrCapabilities` live).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SleepCapabilities {
    /// S0 Low Power Idle = Modern Standby (S0ix).
    pub s0_low_power_idle: bool,
    /// Modern Standby "Network Connected" variant, if known.
    pub s0_network_connected: Option<bool>,
    pub s3: bool,
    pub hibernate: bool,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SleepModel {
    ModernStandbyS0ix,
    S3,
    #[default]
    Unknown,
}

impl SleepCapabilities {
    pub fn model(&self) -> SleepModel {
        if self.s0_low_power_idle {
            SleepModel::ModernStandbyS0ix
        } else if self.s3 {
            SleepModel::S3
        } else {
            SleepModel::Unknown
        }
    }
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Parse `powercfg /a`. Recognizes English and Chinese "available" vs "not available"
/// headers explicitly so systems with zero available sleep states are never misclassified.
pub fn parse_available_sleep_states(text: &str) -> SleepCapabilities {
    let mut caps = SleepCapabilities {
        source: "powercfg /a".into(),
        ..Default::default()
    };
    let mut section = 0usize;
    let mut in_available: Option<bool> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if indent(line) == 0 {
            section += 1;
            let trimmed = line.trim();
            let lower = trimmed.to_lowercase();
            if lower.contains("not available")
                || trimmed.contains("没有以下")
                || trimmed.contains("不可用")
                || trimmed.contains("不支持")
            {
                in_available = Some(false);
            } else if lower.contains("available")
                || trimmed.contains("有以下")
                || trimmed.contains("可用")
            {
                in_available = Some(true);
            } else {
                in_available = Some(section == 1);
            }
            continue;
        }
        if in_available != Some(true) || indent(line) > 4 {
            // Deeper indentation = explanation lines under an unavailable state.
            continue;
        }
        let l = line.trim();
        let upper = l.to_ascii_uppercase();
        if upper.contains("S0") {
            caps.s0_low_power_idle = true;
            let lower = l.to_lowercase();
            if lower.contains("network connected")
                || l.contains("网络已连接")
                || l.contains("已连接网络")
                || l.contains("连接的网络")
            {
                caps.s0_network_connected = Some(true);
            } else if lower.contains("network disconnected")
                || l.contains("网络已断开")
                || l.contains("断开网络")
                || l.contains("断开的网络")
            {
                caps.s0_network_connected = Some(false);
            }
        }
        if upper.contains("S3") {
            caps.s3 = true;
        }
        let lower = l.to_lowercase();
        if lower.starts_with("hibernate") || l.starts_with("休眠") {
            caps.hibernate = true;
        }
    }
    caps
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerRequest {
    /// DISPLAY / SYSTEM / AWAYMODE / EXECUTION / PERFBOOST / ACTIVELOCKSCREEN
    pub category: String,
    /// DRIVER / PROCESS / SERVICE / ...
    pub requester_type: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

static SECTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Z][A-Z ]+)[:：]\s*$").unwrap());
static TAGGED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[([A-Z ]+)\]\s*(.+)$").unwrap());

fn normalize_request_section(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();
    let header = trimmed
        .strip_suffix(':')
        .or_else(|| trimmed.strip_suffix('：'))?
        .trim();
    if header.is_empty() || header.starts_with('[') {
        return None;
    }
    match header.to_ascii_uppercase().as_str() {
        "DISPLAY" => return Some("DISPLAY"),
        "SYSTEM" => return Some("SYSTEM"),
        "AWAYMODE" | "AWAY MODE" => return Some("AWAYMODE"),
        "EXECUTION" => return Some("EXECUTION"),
        "PERFBOOST" | "PERF BOOST" => return Some("PERFBOOST"),
        "ACTIVELOCKSCREEN" | "ACTIVE LOCKSCREEN" => return Some("ACTIVELOCKSCREEN"),
        _ => {}
    }
    match header {
        "显示" => Some("DISPLAY"),
        "系统" => Some("SYSTEM"),
        "离开模式" => Some("AWAYMODE"),
        "执行" => Some("EXECUTION"),
        "性能提升" => Some("PERFBOOST"),
        "活动锁定屏幕" => Some("ACTIVELOCKSCREEN"),
        _ => None,
    }
}

/// Parse `powercfg /requests` (English and Simplified Chinese).
pub fn parse_requests(text: &str) -> Vec<PowerRequest> {
    let mut out: Vec<PowerRequest> = Vec::new();
    let mut category = String::new();
    let mut last_in_category = false;
    for raw in text.lines() {
        let l = raw.trim();
        if l.is_empty() {
            last_in_category = false;
            continue;
        }
        if let Some(norm) = normalize_request_section(l) {
            category = norm.to_string();
            last_in_category = false;
            continue;
        }
        if let Some(c) = SECTION.captures(l) {
            category = c[1].trim().to_string();
            last_in_category = false;
            continue;
        }
        // Unindented unknown section header ending with `:`/`：` clears previous category
        // so items underneath never inherit the wrong section.
        if indent(raw) == 0 && (l.ends_with(':') || l.ends_with('：')) && !l.starts_with('[') {
            category.clear();
            last_in_category = false;
            continue;
        }
        if let Some(c) = TAGGED.captures(l) {
            out.push(PowerRequest {
                category: if category.is_empty() {
                    "UNKNOWN".to_string()
                } else {
                    category.clone()
                },
                requester_type: c[1].trim().to_string(),
                name: c[2].trim().to_string(),
                detail: None,
            });
            last_in_category = true;
            continue;
        }
        // Free text after a tagged line is the requester's reason.
        if last_in_category {
            let clean = l.trim_end_matches(['.', '。']);
            if clean.eq_ignore_ascii_case("none") || clean == "无" {
                last_in_category = false;
                continue;
            }
            if let Some(r) = out.last_mut() {
                r.detail = Some(match r.detail.take() {
                    Some(d) => format!("{d} {l}"),
                    None => l.to_string(),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WakeTimer {
    pub owner_type: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

static TIMER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([A-Z ]+)\]\s*(.+)$").unwrap());
static EXPIRES_EN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*?)\s+expires at\s+(.+?)\.?$").unwrap());
static EXPIRES_ZH_AT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(.*?)\s*设置的计时器(?:在|将于|将在)\s*(.+?)\s*过期(?:\s*[（(]\s*位于\s*(.+?)\s*上\s*[）)])?[。.]?$")
        .unwrap()
});

/// Parse `powercfg /waketimers` (English and Chinese output, including Win11 zh-CN format).
pub fn parse_waketimers(text: &str) -> Vec<WakeTimer> {
    let mut out: Vec<WakeTimer> = Vec::new();
    for raw in text.lines() {
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        if let Some(c) = TIMER.captures(l) {
            let rest = c[2].trim();
            let (owner, expires) = if let Some(e) = EXPIRES_EN.captures(rest) {
                (e[1].trim().to_string(), Some(e[2].trim().to_string()))
            } else if let Some(e) = EXPIRES_ZH_AT.captures(rest) {
                let tm = e[2].trim();
                let exp = match e
                    .get(3)
                    .map(|m| m.as_str().trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(dt) => format!("{tm} {dt}"),
                    None => tm.to_string(),
                };
                (e[1].trim().to_string(), Some(exp))
            } else {
                (rest.to_string(), None)
            };
            out.push(WakeTimer {
                owner_type: c[1].trim().to_string(),
                owner,
                expires,
                reason: None,
            });
        } else if let Some(last) = out.last_mut() {
            let stripped = l
                .strip_prefix("Reason:")
                .or_else(|| l.strip_prefix("原因:"))
                .or_else(|| l.strip_prefix("原因："))
                .map(str::trim)
                .unwrap_or(l);
            if !stripped.is_empty() {
                last.reason = Some(match last.reason.take() {
                    Some(prev) => format!("{prev} {stripped}"),
                    None => stripped.to_string(),
                });
            }
        }
    }
    out
}

/// Parse `powercfg /devicequery wake_armed` (one device per line, `NONE` / `无` if empty).
pub fn parse_wake_armed(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            let clean = l.trim_end_matches(['.', '。']);
            !clean.is_empty() && !clean.eq_ignore_ascii_case("none") && clean != "无"
        })
        .map(String::from)
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LastWake {
    pub history_count: Option<u32>,
    pub source_count: Option<u32>,
    pub sources: Vec<String>,
}

static COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:count|计数)\s*[-:：]\s*(\d+)\s*$").unwrap());

/// Parse `powercfg /lastwake` (English and Chinese, including non-device wake sources).
pub fn parse_lastwake(text: &str) -> LastWake {
    let mut lw = LastWake::default();
    let mut fallback_types: Vec<String> = Vec::new();
    for raw in text.lines() {
        let l = raw.trim();
        if let Some(c) = COUNT.captures(l) {
            let n: u32 = c[1].parse().unwrap_or(0);
            let lower = l.to_lowercase();
            if lower.contains("source") || l.contains("源") {
                lw.source_count = Some(n);
            } else if lower.contains("history") || l.contains("历史") {
                lw.history_count = Some(n);
            }
            continue;
        }
        for key in [
            "Friendly Name:",
            "Description:",
            "Instance Path:",
            "Owner:",
            "友好名称:",
            "友好名称：",
            "描述:",
            "描述：",
            "实例路径:",
            "实例路径：",
            "所有者:",
            "所有者：",
        ] {
            if let Some(v) = l.strip_prefix(key) {
                let v = v.trim();
                if !v.is_empty() && !lw.sources.iter().any(|s| s == v) {
                    lw.sources.push(v.to_string());
                }
                break;
            }
        }
        for tkey in ["Type:", "类型:", "类型："] {
            if let Some(v) = l.strip_prefix(tkey) {
                let v = v.trim();
                if !v.is_empty()
                    && !v.eq_ignore_ascii_case("device")
                    && v != "设备"
                    && !fallback_types.iter().any(|s| s == v)
                {
                    fallback_types.push(v.to_string());
                }
                break;
            }
        }
        if (l.eq_ignore_ascii_case("Power Button") || l == "电源按钮")
            && !lw.sources.iter().any(|s| s == l)
        {
            lw.sources.push(l.to_string());
        }
    }
    if lw.sources.is_empty() {
        lw.sources = fallback_types;
    }
    lw
}

impl LastWake {
    /// `/lastwake` gave nothing usable (typical on Modern Standby).
    pub fn is_unhelpful(&self) -> bool {
        self.sources.is_empty() || self.source_count == Some(0) || self.history_count == Some(0)
    }
}
