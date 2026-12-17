//! The list of events wincause cares about, shared by the live collector
//! (XPath for `EvtQuery`) and the offline EVTX filter.

/// (channel, provider, event ids)
pub struct EventSpec {
    pub channel: &'static str,
    pub provider: &'static str,
    pub ids: &'static [u32],
}

pub static EVENT_SPECS: &[EventSpec] = &[
    // Unexpected shutdown / sleep / modern standby transitions
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-Kernel-Power",
        ids: &[41, 42, 107, 506, 507],
    },
    // Wake source
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-Power-Troubleshooter",
        ids: &[1],
    },
    // "The computer has rebooted from a bugcheck" (legacy source name too)
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-WER-SystemErrorReporting",
        ids: &[1001],
    },
    EventSpec {
        channel: "System",
        provider: "BugCheck",
        ids: &[1001],
    },
    // "The previous system shutdown was unexpected"
    EventSpec {
        channel: "System",
        provider: "EventLog",
        ids: &[6008],
    },
    // GPU timeout detection and recovery
    EventSpec {
        channel: "System",
        provider: "Display",
        ids: &[4101],
    },
    // Hardware errors (include 1 and 41 for non-informational records; isolated into
    // its own XPath chunk so noisy WHEA storms cannot evict 6008 / 4101).
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-WHEA-Logger",
        ids: &[1, 17, 18, 19, 20, 41, 46, 47],
    },
    // Driver installs and Windows Update installs
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-UserPnp",
        ids: &[20001, 20003],
    },
    EventSpec {
        channel: "System",
        provider: "Microsoft-Windows-WindowsUpdateClient",
        ids: &[19, 20],
    },
    // Application crashes / hangs / WER
    EventSpec {
        channel: "Application",
        provider: "Application Error",
        ids: &[1000],
    },
    EventSpec {
        channel: "Application",
        provider: "Application Hang",
        ids: &[1002],
    },
    EventSpec {
        channel: "Application",
        provider: "Windows Error Reporting",
        ids: &[1001],
    },
];

/// Is this (provider, id) pair one we classify?
pub fn is_interesting(provider: &str, id: u32) -> bool {
    EVENT_SPECS.iter().any(|s| s.provider.eq_ignore_ascii_case(provider) && s.ids.contains(&id))
        // BugCheck is sometimes logged under its legacy source name.
        || (provider.eq_ignore_ascii_case("BugCheck") && id == 1001)
}

/// Build one combined XPath query per channel (for display / `wevtutil`).
/// For live `EvtQuery`, use [`xpath_queries_chunked`] to stay under the Windows
/// Event Log ~20-expression limit.
pub fn xpath_queries(window_ms: u64) -> Vec<(&'static str, String)> {
    let mut channels: Vec<&'static str> = EVENT_SPECS.iter().map(|s| s.channel).collect();
    channels.dedup();
    channels
        .into_iter()
        .map(|ch| {
            let clauses: Vec<String> = EVENT_SPECS
                .iter()
                .filter(|s| s.channel == ch)
                .map(spec_clause)
                .collect();
            (
                ch,
                format!(
                    "*[System[({}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]",
                    clauses.join(" or ")
                ),
            )
        })
        .collect()
}

fn spec_clause(s: &EventSpec) -> String {
    let ids = s
        .ids
        .iter()
        .map(|i| format!("EventID={i}"))
        .collect::<Vec<_>>()
        .join(" or ");
    format!("(Provider[@Name='{}'] and ({ids}))", s.provider)
}

fn spec_expr_count(s: &EventSpec) -> usize {
    1 + s.ids.len()
}

/// Maximum atomic comparisons per XPath query to stay safely below the Windows
/// Event Log `EvtQuery` ~20-expression cap (`ERROR_EVT_INVALID_QUERY`).
pub const MAX_XPATH_EXPRESSIONS: usize = 14;

/// Build chunked XPath queries per channel, each staying within
/// [`MAX_XPATH_EXPRESSIONS`] conditions (including the `timediff` clause).
/// Noisy providers like `Microsoft-Windows-WHEA-Logger` get a dedicated chunk so
/// high-frequency corrected errors cannot crowd out Event 6008 or Display 4101 (I7).
pub fn xpath_queries_chunked(window_ms: u64) -> Vec<(&'static str, String)> {
    let mut channels: Vec<&'static str> = EVENT_SPECS.iter().map(|s| s.channel).collect();
    channels.dedup();
    let mut out = Vec::new();
    for ch in channels {
        let mut batch: Vec<String> = Vec::new();
        let mut exprs = 1usize; // TimeCreated[timediff(...)]
        for s in EVENT_SPECS.iter().filter(|s| s.channel == ch) {
            let isolated = s
                .provider
                .eq_ignore_ascii_case("Microsoft-Windows-WHEA-Logger");
            if isolated {
                out.push((
                    ch,
                    format!(
                        "*[System[({}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]",
                        spec_clause(s)
                    ),
                ));
                continue;
            }
            let cost = spec_expr_count(s);
            if !batch.is_empty() && exprs + cost > MAX_XPATH_EXPRESSIONS {
                out.push((
                    ch,
                    format!(
                        "*[System[({}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]",
                        batch.join(" or ")
                    ),
                ));
                batch.clear();
                exprs = 1;
            }
            batch.push(spec_clause(s));
            exprs += cost;
        }
        if !batch.is_empty() {
            out.push((
                ch,
                format!(
                    "*[System[({}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]",
                    batch.join(" or ")
                ),
            ));
        }
    }
    out
}
