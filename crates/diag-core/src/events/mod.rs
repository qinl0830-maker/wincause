//! Windows Event XML parsing (schema `http://schemas.microsoft.com/win/2004/08/events/event`).
//!
//! The same XML comes from three places, so one parser serves them all:
//! live `EvtRender(EvtRenderEventXml)`, `wevtutil qe /f:xml`, and offline `.evtx`
//! files rendered by the `evtx` crate.

pub mod classify;
#[cfg(feature = "evtx")]
pub mod evtx_file;
pub mod query;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use crate::model::WinEvent;

#[derive(Debug, thiserror::Error)]
pub enum EventParseError {
    #[error("XML error: {0}")]
    Xml(#[from] roxmltree::Error),
    #[error("missing <{0}> in event")]
    Missing(&'static str),
    #[error("bad timestamp {0:?}")]
    BadTime(String),
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

fn event_from_node(ev: roxmltree::Node) -> Result<WinEvent, EventParseError> {
    let sys = child(ev, "System").ok_or(EventParseError::Missing("System"))?;
    let provider = child(sys, "Provider")
        .and_then(|p| {
            p.attribute("Name")
                .or_else(|| p.attribute("EventSourceName"))
        })
        .unwrap_or_default()
        .to_string();
    let event_id = child(sys, "EventID")
        .and_then(|e| e.text())
        .and_then(|t| t.trim().parse::<u32>().ok())
        .ok_or(EventParseError::Missing("EventID"))?;
    let level = child(sys, "Level")
        .and_then(|e| e.text())
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(4);
    let channel = child(sys, "Channel")
        .and_then(|e| e.text())
        .unwrap_or_default()
        .trim()
        .to_string();
    let ts = child(sys, "TimeCreated")
        .and_then(|e| e.attribute("SystemTime"))
        .ok_or(EventParseError::Missing("TimeCreated"))?;
    let time = parse_time(ts).ok_or_else(|| EventParseError::BadTime(ts.to_string()))?;
    let computer = child(sys, "Computer")
        .and_then(|e| e.text())
        .map(|s| s.trim().to_string());
    let record_id = child(sys, "EventRecordID")
        .and_then(|e| e.text())
        .and_then(|t| t.trim().parse().ok());

    let mut data = BTreeMap::new();
    let mut data_list = Vec::new();
    if let Some(ed) = child(ev, "EventData") {
        for d in ed
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Data")
        {
            let v = d.text().unwrap_or_default().trim().to_string();
            if let Some(name) = d.attribute("Name") {
                data.insert(name.to_string(), v.clone());
            }
            data_list.push(v);
        }
    }
    if let Some(ud) = child(ev, "UserData") {
        // UserData has one provider-specific wrapper element containing leaves.
        for wrapper in ud.children().filter(|c| c.is_element()) {
            for leaf in wrapper.children().filter(|c| c.is_element()) {
                let v = leaf.text().unwrap_or_default().trim().to_string();
                data.insert(leaf.tag_name().name().to_string(), v.clone());
                data_list.push(v);
            }
        }
    }
    Ok(WinEvent {
        provider,
        event_id,
        level,
        channel,
        time,
        computer,
        record_id,
        data,
        data_list,
    })
}

/// Parse a single `<Event>` document.
pub fn parse_event_xml(xml: &str) -> Result<WinEvent, EventParseError> {
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    let ev = if root.tag_name().name() == "Event" {
        root
    } else {
        root.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Event")
            .ok_or(EventParseError::Missing("Event"))?
    };
    event_from_node(ev)
}

/// Parse text containing many `<Event>` elements (e.g. `wevtutil qe ... /f:xml`, which
/// prints events back to back without a root element, or an `<Events>` export).
/// Malformed individual events are returned as errors without aborting the rest.
pub fn parse_events_xml_multi(text: &str) -> Vec<Result<WinEvent, EventParseError>> {
    let mut body = text.trim_start_matches('\u{feff}').trim();
    if body.starts_with("<?xml") {
        if let Some(end) = body.find("?>") {
            body = body[end + 2..].trim();
        }
    }
    let wrapped = format!("<Events>{body}</Events>");
    match roxmltree::Document::parse(&wrapped) {
        Ok(doc) => doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Event")
            .map(event_from_node)
            .collect(),
        Err(_) => {
            // Fall back to splitting on </Event> so one broken record does not lose the file.
            body.split_inclusive("</Event>")
                .filter(|chunk| chunk.contains("<Event"))
                .map(|chunk| {
                    let start = chunk.find("<Event").unwrap_or(0);
                    parse_event_xml(&chunk[start..])
                })
                .collect()
        }
    }
}
