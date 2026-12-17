//! Live event log access through the Windows Event Log API
//! (`EvtQuery` + `EvtNext` + `EvtRender(EvtRenderEventXml)`).
//!
//! The XPath filter (providers, event ids, `timediff` window) comes from
//! `diag_core::events::query`, so the service does the filtering and we never
//! scan whole logs.

use diag_core::events::{parse_event_xml, query::xpath_queries_chunked};
use diag_core::WinEvent;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};

use super::{from_wide, WideString};
use crate::{Result, WinError};

const BATCH: usize = 64;
const MAX_PER_CHANNEL: usize = 5000;

struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

fn render_xml(event: EVT_HANDLE, buf: &mut Vec<u16>) -> Result<String> {
    loop {
        let mut used = 0u32;
        let mut props = 0u32;
        let res = unsafe {
            EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                (buf.len() * 2) as u32,
                Some(buf.as_mut_ptr() as *mut _),
                &mut used,
                &mut props,
            )
        };
        match res {
            Ok(()) => return Ok(from_wide(&buf[..(used as usize / 2).min(buf.len())])),
            Err(e)
                if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult()
                    && (used as usize / 2) > buf.len() =>
            {
                buf.resize(used as usize / 2 + 1, 0);
            }
            Err(e) => return Err(WinError::Api(format!("EvtRender: {e}"))),
        }
    }
}

/// Query one channel with an XPath filter (newest first).
fn query_channel(channel: &str, xpath: &str, warnings: &mut Vec<String>) -> Result<Vec<WinEvent>> {
    let ch = WideString::new(channel);
    let q = WideString::new(xpath);
    let results = unsafe {
        EvtQuery(
            None,
            ch.pcwstr(),
            q.pcwstr(),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map_err(|e| WinError::Api(format!("EvtQuery({channel}): {e}")))?;
    let results = Handle(results);
    let mut out = Vec::new();
    let mut buf = vec![0u16; 32 * 1024];
    let mut parse_errors = 0usize;
    let mut timeouts = 0u32;
    loop {
        let mut raw = [0isize; BATCH];
        let mut returned = 0u32;
        let next = unsafe { EvtNext(results.0, &mut raw, 10_000, 0, &mut returned) };
        if let Err(e) = next {
            if e.code() == ERROR_TIMEOUT.to_hresult() && timeouts < 3 {
                timeouts += 1;
                continue;
            }
            if e.code() != ERROR_NO_MORE_ITEMS.to_hresult() {
                warnings.push(format!("EvtNext({channel}): {e}"));
            }
            break;
        }
        timeouts = 0;
        for h in raw.iter().take(returned as usize) {
            let ev = Handle(EVT_HANDLE(*h));
            match render_xml(ev.0, &mut buf).map(|xml| parse_event_xml(&xml)) {
                Ok(Ok(e)) => out.push(e),
                _ => parse_errors += 1,
            }
        }
        if out.len() >= MAX_PER_CHANNEL {
            warnings.push(format!(
                "{channel}: stopped after {MAX_PER_CHANNEL} matching events"
            ));
            break;
        }
    }
    if parse_errors > 0 {
        warnings.push(format!(
            "{channel}: {parse_errors} event(s) could not be rendered or parsed"
        ));
    }
    Ok(out)
}

pub fn query_events(window_days: u32) -> Result<(Vec<WinEvent>, Vec<String>)> {
    let window_ms = u64::from(window_days.max(1)) * 24 * 3600 * 1000;
    let mut warnings = Vec::new();
    let mut all = Vec::new();
    let mut seen_records = std::collections::BTreeSet::new();
    for (channel, xpath) in xpath_queries_chunked(window_ms) {
        match query_channel(channel, &xpath, &mut warnings) {
            Ok(v) => {
                for ev in v {
                    let key = (ev.channel.clone(), ev.record_id);
                    if ev.record_id.is_none() || seen_records.insert(key) {
                        all.push(ev);
                    }
                }
            }
            Err(e) => warnings.push(e.to_string()),
        }
    }
    Ok((all, warnings))
}
