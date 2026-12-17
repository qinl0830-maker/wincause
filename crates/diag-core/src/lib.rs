//! # diag-core
//!
//! Platform-independent core of **wincause**. Nothing in this crate calls an OS API:
//! every function takes bytes, text or already-parsed structures, so the whole crate
//! builds and is tested on Linux, macOS and Windows alike.
//!
//! Main entry points:
//! * [`dump::analyze_dump_bytes`] – offline quick-check of a Windows x64 kernel minidump
//! * [`events::parse_event_xml`] / [`events::parse_events_xml_multi`] – Windows Event XML
//! * [`power`] – `powercfg` text parsers, SleepStudy report parser and wake analyzer
//! * [`pipeline::analyze`] – turn collected inputs into a [`model::DiagnosticBundle`]
//! * [`report::build_export`] – redacted Markdown/JSON bundle with audit

pub mod dump;
pub mod events;
pub mod fix;
pub mod model;
pub mod pipeline;
pub mod power;
pub mod redact;
pub mod report;
pub mod rules;
pub mod symbols;
pub mod text;
pub mod timeline;

pub use model::*;
pub use text::{Lang, Text};

/// Name of the command-line tool; used in reports.
pub const TOOL_NAME: &str = "wincause";
/// Version of this crate, embedded in reports.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Version of the JSON bundle schema.
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
