//! Offline `.evtx` reading through the `evtx` crate. Records are rendered to XML
//! and then go through the same parser as live events.

use std::path::Path;

use chrono::{DateTime, Utc};

use super::{parse_event_xml, query::is_interesting};
use crate::model::WinEvent;

#[derive(Debug, Default)]
pub struct EvtxReadStats {
    pub records_seen: usize,
    pub records_kept: usize,
    pub record_errors: usize,
}

/// Read interesting events newer than `since` from an EVTX file.
pub fn read_evtx_file(
    path: &Path,
    since: Option<DateTime<Utc>>,
) -> Result<(Vec<WinEvent>, EvtxReadStats), String> {
    let mut parser =
        evtx::EvtxParser::from_path(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut stats = EvtxReadStats::default();
    let mut out = Vec::new();
    for rec in parser.records() {
        stats.records_seen += 1;
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                stats.record_errors += 1;
                continue;
            }
        };
        match parse_event_xml(&rec.data) {
            Ok(ev) => {
                if since.map(|s| ev.time < s).unwrap_or(false)
                    || !is_interesting(&ev.provider, ev.event_id)
                {
                    continue;
                }
                stats.records_kept += 1;
                out.push(ev);
            }
            Err(_) => stats.record_errors += 1,
        }
    }
    Ok((out, stats))
}
