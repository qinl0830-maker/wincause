//! Offline plain-language knowledge base (TOML) and matcher.
//!
//! A rule matches one incident. Conditions are ANDed:
//! `kinds`, `when.bugcheck`, `when.param1`, `when.event_id`, `when.provider`,
//! `when.facts` (regex per fact), `when.num_lt` / `when.num_gt` (numeric facts),
//! `when.related_any` / `when.related_none` (incident kinds near it in time),
//! `when.min_repeat`.
//!
//! Rules with `fallback = true` are only tried when no regular rule matched the
//! incident; among fallbacks the first match (file order) wins.
//! User rule files override built-in rules with the same `id`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Duration;
use regex::Regex;
use serde::Deserialize;

use crate::dump::bugcheck;
use crate::model::*;
use crate::text::{Text, TextList};

/// Built-in rules, embedded at compile time.
pub const BUILTIN_RULES: &str = include_str!("../../rules/builtin.toml");

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    pub bugcheck: Option<Vec<u32>>,
    pub param1: Option<Vec<u64>>,
    pub event_id: Option<Vec<u32>>,
    pub provider: Option<String>,
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    #[serde(default)]
    pub num_lt: BTreeMap<String, f64>,
    #[serde(default)]
    pub num_gt: BTreeMap<String, f64>,
    #[serde(default)]
    pub related_any: Vec<String>,
    #[serde(default)]
    pub related_none: Vec<String>,
    pub min_repeat: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kinds: Vec<String>,
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    #[serde(default)]
    pub fallback: bool,
    #[serde(default)]
    pub boost_if_related: Vec<String>,
    #[serde(default)]
    pub when: When,
    pub title: Text,
    pub explain: Text,
    #[serde(default)]
    pub actions: TextList,
    #[serde(default)]
    pub references: Vec<String>,
}

fn default_confidence() -> Confidence {
    Confidence::Medium
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    #[allow(dead_code)]
    schema: u32,
    #[serde(default, rename = "rule")]
    rules: Vec<Rule>,
}

#[derive(Debug)]
struct Compiled {
    rule: Rule,
    fact_res: Vec<(String, Regex)>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("rule file parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("rule {id}: invalid regex for fact {fact}: {err}")]
    Regex {
        id: String,
        fact: String,
        err: regex::Error,
    },
    #[error("duplicate rule id {0} within one file")]
    Duplicate(String),
}

#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Compiled>,
}

impl RuleSet {
    /// Built-in rules only.
    pub fn builtin() -> Self {
        Self::from_toml(BUILTIN_RULES).expect("built-in rules must be valid")
    }

    pub fn from_toml(text: &str) -> Result<Self, RuleError> {
        let mut set = RuleSet::default();
        set.merge_toml(text)?;
        Ok(set)
    }

    /// Add rules from another file; same `id` replaces the existing rule in place.
    pub fn merge_toml(&mut self, text: &str) -> Result<usize, RuleError> {
        let file: RuleFile = toml::from_str(text)?;
        let mut seen = BTreeSet::new();
        let n = file.rules.len();
        for rule in file.rules {
            if !seen.insert(rule.id.clone()) {
                return Err(RuleError::Duplicate(rule.id));
            }
            let mut fact_res = Vec::new();
            for (fact, pat) in &rule.when.facts {
                let re = Regex::new(pat).map_err(|err| RuleError::Regex {
                    id: rule.id.clone(),
                    fact: fact.clone(),
                    err,
                })?;
                fact_res.push((fact.clone(), re));
            }
            let c = Compiled { rule, fact_res };
            match self.rules.iter_mut().find(|r| r.rule.id == c.rule.id) {
                Some(slot) => *slot = c,
                None => self.rules.push(c),
            }
        }
        Ok(n)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    pub fn ids(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.rule.id.as_str()).collect()
    }

    /// Evaluate all rules over all incidents.
    pub fn evaluate(&self, incidents: &[Incident]) -> Vec<Finding> {
        self.evaluate_with_chains(incidents, &[])
    }

    /// Evaluate all rules over all incidents using the canonical crash-chain pairing
    /// table so `dump_bug_check` reflects actual 1-to-1 dump pairing (I4).
    pub fn evaluate_with_chains(
        &self,
        incidents: &[Incident],
        chains: &[CrashChain],
    ) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();
        for inc in incidents {
            let related = related_tags_with_chains(incidents, inc, chains);
            let facts = inc.facts();
            let num_facts = inc.numeric_facts();
            let mut matched = false;
            let mut matched_bugcheck = false;
            for c in self.rules.iter().filter(|c| !c.rule.fallback) {
                if matches(c, inc, &facts, &num_facts, &related) {
                    matched = true;
                    // Custom rules matching `when.facts.bugcheck_code` also explain the bug check (G8).
                    if c.rule.when.bugcheck.is_some()
                        || c.rule.when.facts.contains_key("bugcheck_code")
                    {
                        matched_bugcheck = true;
                    }
                    push_finding(&mut findings, c, inc, &facts, &related);
                }
            }
            if !matched {
                if let Some(c) = self
                    .rules
                    .iter()
                    .filter(|c| c.rule.fallback)
                    .find(|c| matches(c, inc, &facts, &num_facts, &related))
                {
                    push_finding(&mut findings, c, inc, &facts, &related);
                }
            } else if !matched_bugcheck && bugcheck_of(inc).is_some() {
                // Orthogonal KP41 rules (e.g. kp41-during-sleep) must not suppress
                // bug check fallback explanations such as bsod-9f-other / bsod-generic.
                if let Some(c) = self
                    .rules
                    .iter()
                    .filter(|c| {
                        c.rule.fallback
                            && (c.rule.when.bugcheck.is_some()
                                || c.rule.when.facts.contains_key("bugcheck_code"))
                    })
                    .find(|c| matches(c, inc, &facts, &num_facts, &related))
                {
                    push_finding(&mut findings, c, inc, &facts, &related);
                }
            }
        }
        findings.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then(a.incident_ids.first().cmp(&b.incident_ids.first()))
        });
        findings
    }
}

fn hosts_match(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => true,
    }
}

fn times_of(i: &Incident) -> Vec<chrono::DateTime<chrono::Utc>> {
    if i.occurrence_times.is_empty() {
        vec![i.time]
    } else {
        i.occurrence_times.clone()
    }
}

/// Kinds of incidents near `inc`: 15 min before to 30 min after (expanding `occurrence_times`
/// on BOTH sides), plus `driver_change_72h` / `update_72h` for successful changes in the 72 h before.
pub fn related_tags(incidents: &[Incident], inc: &Incident) -> BTreeSet<String> {
    related_tags_with_chains(incidents, inc, &[])
}

pub fn related_tags_with_chains(
    incidents: &[Incident],
    inc: &Incident,
    chains: &[CrashChain],
) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    if inc.snapshot {
        return tags;
    }
    let inc_times = times_of(inc);
    let inc_bc = bugcheck_of(inc);

    // If canonical chains exist, derive `dump_bug_check` STRICTLY from the same paired chain (I4).
    if !chains.is_empty() {
        if let Some(chain) = chains.iter().find(|c| c.markers.contains(&inc.id)) {
            let has_paired_dump = chain.markers.iter().any(|&mid| {
                mid != inc.id
                    && incidents.iter().any(|o| {
                        o.id == mid
                            && matches!(
                                o.kind,
                                IncidentKind::BugCheck {
                                    source: BugCheckSource::DumpFile,
                                    live_dump: false,
                                    ..
                                }
                            )
                    })
            });
            if has_paired_dump {
                tags.insert("bug_check".into());
                tags.insert("dump_bug_check".into());
            }
        }
    }

    let min_t = *inc_times.iter().min().unwrap_or(&inc.time);
    let max_t = *inc_times.iter().max().unwrap_or(&inc.time);
    for o in incidents.iter().filter(|o| o.id != inc.id && !o.snapshot) {
        if !hosts_match(inc.source_host.as_deref(), o.source_host.as_deref()) {
            continue;
        }
        let o_times = times_of(o);
        let near = inc_times.iter().any(|&it| {
            let from = it - Duration::minutes(15);
            let to = it + Duration::minutes(30);
            o_times.iter().any(|&ot| ot >= from && ot <= to)
        });
        if near {
            tags.insert(o.kind.tag().to_string());
            if let IncidentKind::WerReport { event_name, p1 } = &o.kind {
                if event_name.eq_ignore_ascii_case("LiveKernelEvent")
                    && p1
                        .as_deref()
                        .map(|p| p.eq_ignore_ascii_case("141") || p.eq_ignore_ascii_case("117"))
                        .unwrap_or(false)
                {
                    tags.insert("wer_livekernel_gpu".into());
                }
            }
            // When evaluating without canonical chains, only treat a nearby dump as
            // `dump_bug_check` if it is a non-live dump with matching bug check code (I4).
            if chains.is_empty()
                && matches!(
                    o.kind,
                    IncidentKind::BugCheck {
                        source: BugCheckSource::DumpFile,
                        live_dump: false,
                        ..
                    }
                )
            {
                let code_ok = match (bugcheck_of(o), inc_bc) {
                    (Some((a, _)), Some((b, _))) => a == b,
                    _ => true,
                };
                if code_ok {
                    tags.insert("dump_bug_check".into());
                }
            }
        }
        // Without canonical chains, also recognize an earlier same-code dump within 24 h.
        if chains.is_empty()
            && matches!(
                o.kind,
                IncidentKind::BugCheck {
                    source: BugCheckSource::DumpFile,
                    live_dump: false,
                    ..
                }
            )
            && o.time <= inc.time
            && inc.time - o.time <= Duration::hours(24)
        {
            if let (Some((a, _)), Some((b, _))) = (bugcheck_of(o), inc_bc) {
                if a == b {
                    tags.insert("bug_check".into());
                    tags.insert("dump_bug_check".into());
                }
            }
        }
        if o.time <= max_t && o.time >= min_t - Duration::hours(72) {
            match o.kind {
                IncidentKind::DriverChange { success: true, .. } => {
                    tags.insert("driver_change_72h".into());
                }
                IncidentKind::UpdateInstalled { success: true, .. } => {
                    tags.insert("update_72h".into());
                }
                _ => {}
            }
        }
    }
    tags
}

fn bugcheck_of(inc: &Incident) -> Option<(u32, u64)> {
    match &inc.kind {
        IncidentKind::KernelPower41 {
            bugcheck_code,
            bugcheck_params,
            ..
        } if *bugcheck_code != 0 => {
            Some((bugcheck::normalize(*bugcheck_code), bugcheck_params[0].0))
        }
        IncidentKind::BugCheck { code, params, .. } if *code != 0 => {
            Some((bugcheck::normalize(*code), params[0].0))
        }
        _ => None,
    }
}

fn matches(
    c: &Compiled,
    inc: &Incident,
    facts: &BTreeMap<&'static str, String>,
    num_facts: &BTreeMap<&'static str, f64>,
    related: &BTreeSet<String>,
) -> bool {
    let r = &c.rule;
    let w = &r.when;
    if !r.kinds.iter().any(|k| k == inc.kind.tag()) {
        return false;
    }
    if let Some(codes) = &w.bugcheck {
        match bugcheck_of(inc) {
            Some((code, _)) if codes.contains(&code) => {}
            _ => return false,
        }
    }
    if let Some(p1) = &w.param1 {
        match bugcheck_of(inc) {
            Some((_, p)) if p1.contains(&p) => {}
            _ => return false,
        }
    }
    if let Some(ids) = &w.event_id {
        if !inc.event_id.map(|i| ids.contains(&i)).unwrap_or(false) {
            return false;
        }
    }
    if let Some(p) = &w.provider {
        if !inc
            .provider
            .as_deref()
            .map(|x| x.eq_ignore_ascii_case(p))
            .unwrap_or(false)
        {
            return false;
        }
    }
    for (fact, re) in &c.fact_res {
        match facts.get(fact.as_str()) {
            Some(v) if re.is_match(v) => {}
            _ => return false,
        }
    }
    // Compare unrounded numeric values first so display formatting never flips thresholds (I15).
    for (fact, lim) in &w.num_lt {
        let val = num_facts
            .get(fact.as_str())
            .copied()
            .or_else(|| facts.get(fact.as_str()).and_then(|v| v.parse::<f64>().ok()));
        match val {
            Some(v) if v < *lim => {}
            _ => return false,
        }
    }
    for (fact, lim) in &w.num_gt {
        let val = num_facts
            .get(fact.as_str())
            .copied()
            .or_else(|| facts.get(fact.as_str()).and_then(|v| v.parse::<f64>().ok()));
        match val {
            Some(v) if v > *lim => {}
            _ => return false,
        }
    }
    if !w.related_any.is_empty() && !w.related_any.iter().any(|t| related.contains(t)) {
        return false;
    }
    if w.related_none.iter().any(|t| related.contains(t)) {
        return false;
    }
    if let Some(n) = w.min_repeat {
        if inc.repeat_count < n {
            return false;
        }
    }
    true
}

fn fill(template: &str, facts: &BTreeMap<&'static str, String>) -> String {
    let mut s = template.to_string();
    for (k, v) in facts {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}

fn fill_text(t: &Text, facts: &BTreeMap<&'static str, String>) -> Text {
    Text {
        en: fill(&t.en, facts),
        zh: fill(&t.zh, facts),
    }
}

fn push_finding(
    findings: &mut Vec<Finding>,
    c: &Compiled,
    inc: &Incident,
    facts: &BTreeMap<&'static str, String>,
    related: &BTreeSet<String>,
) {
    let r = &c.rule;
    let mut confidence = r.confidence;
    let boosted: Vec<&String> = r
        .boost_if_related
        .iter()
        .filter(|t| related.contains(*t))
        .collect();
    if !boosted.is_empty() {
        confidence = confidence.raise();
    }
    let is_offline_tier = |tier: EvidenceTier| {
        matches!(
            tier,
            EvidenceTier::OfflineQuickCheck | EvidenceTier::StackScanHeuristic
        )
    };
    // Offline dump evidence can never be "high".
    if is_offline_tier(inc.tier) && confidence > Confidence::Medium {
        confidence = Confidence::Medium;
    }
    let title = fill_text(&r.title, facts);
    let mut ev = format!(
        "{} · {}",
        inc.time.format("%Y-%m-%d %H:%M UTC"),
        inc.summary.en
    );
    if inc.repeat_count > 1 {
        ev.push_str(&format!(" (x{})", inc.repeat_count));
    }
    let mut extra: Vec<String> = boosted.iter().map(|t| format!("nearby: {t}")).collect();
    if let IncidentKind::BugCheck {
        culprit: Some(cu),
        symbol_module,
        ..
    } = &inc.kind
    {
        if symbol_module.is_none() {
            extra.push(format!(
                "offline candidate module: {cu} (address-range lookup, not verified)"
            ));
        }
    }
    if let IncidentKind::BugCheck {
        symbol_module: Some(m),
        ..
    } = &inc.kind
    {
        extra.push(format!("debugger (symbols) blames: {m}"));
    }

    // Never merge a SymbolVerified finding with an OfflineQuickCheck / EventLog finding:
    // offline candidates must stay isolated and capped at Medium regardless of other crashes.
    let inc_sym = inc.tier == EvidenceTier::SymbolVerified;
    if let Some(f) = findings.iter_mut().find(|f| {
        f.rule_id == r.id && f.title == title && (f.tier == EvidenceTier::SymbolVerified) == inc_sym
    }) {
        if !f.incident_ids.contains(&inc.id) {
            f.incident_ids.push(inc.id);
        }
        if f.evidence.len() < 8 {
            f.evidence.push(ev);
        }
        for e in extra {
            if !f.evidence.contains(&e) && f.evidence.len() < 12 {
                f.evidence.push(e);
            }
        }
        if is_offline_tier(inc.tier) && !inc_sym {
            f.tier = inc.tier;
        }
        if confidence > f.confidence {
            f.confidence = confidence;
        }
        // Red line 1: any finding backed by offline dump analysis without symbols
        // must stay capped at Medium even after merging related EventLog records.
        if is_offline_tier(f.tier) && f.confidence > Confidence::Medium {
            f.confidence = Confidence::Medium;
        }
        return;
    }
    let mut evidence = vec![ev];
    evidence.extend(extra);
    findings.push(Finding {
        rule_id: r.id.clone(),
        incident_ids: vec![inc.id],
        confidence,
        tier: inc.tier,
        title,
        explanation: fill_text(&r.explain, facts),
        actions: TextList {
            en: r.actions.en.iter().map(|a| fill(a, facts)).collect(),
            zh: r.actions.zh.iter().map(|a| fill(a, facts)).collect(),
        },
        evidence,
        references: r.references.clone(),
    });
}
