//! wincause — one-shot crash, blue screen and wake diagnoser for Windows 10/11.
//!
//! Live collection needs Windows; every command also accepts offline inputs
//! (EVTX / Event XML exports, dump files, saved powercfg output, SleepStudy HTML),
//! which is also how the tool is exercised on Linux/macOS.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::{Duration, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use diag_core::dump::DumpAnalysis;
use diag_core::fix::{CrashDumpState, FixAction, FixContext};
use diag_core::pipeline::{analyze, deduplicate_events, AnalysisInput};
use diag_core::power::{powercfg as pc, sleepstudy, SourceStatus, WakeInputs};
use diag_core::redact::Category;
use diag_core::report;
use diag_core::rules::RuleSet;
use diag_core::timeline::TimelineConfig;
use diag_core::{DiagnosticBundle, Lang, SkippedItem, Text, WinEvent};
use diag_win::WinError;

#[derive(Parser)]
#[command(
    name = "wincause",
    version,
    about = "Find out why Windows crashed, blue-screened or woke up — with a privacy-safe report you can share."
)]
struct Cli {
    /// Output language: auto, en, zh
    #[arg(long, global = true, default_value = "auto")]
    lang: String,
    /// Extra TOML rule files (same id overrides a built-in rule)
    #[arg(long = "rules", global = true)]
    rules: Vec<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Health check: de-noised timeline of the last N days with explanations
    Scan(ScanArgs),
    /// Analyze blue screen dump files (offline quick-check, optional symbol mode)
    Bsod(BsodArgs),
    /// Diagnose sleep problems and unexpected wake-ups
    Wake(WakeArgs),
    /// Write a redacted Markdown/JSON bundle for AI assistants or forums
    ExportAi(ExportArgs),
    /// List safe, reversible fixes and apply one after explicit confirmation
    Fix(FixArgs),
    /// Validate or list knowledge-base rules
    Rules(RulesArgs),
}

#[derive(Args, Clone, Default)]
struct SourceArgs {
    /// Days to look back (1..=3650)
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..=3650))]
    days: u32,
    /// Offline .evtx file(s) (e.g. exported System.evtx / Application.evtx)
    #[arg(long = "evtx")]
    evtx: Vec<PathBuf>,
    /// Offline Event XML file(s) (`wevtutil qe System /f:xml > file.xml`)
    #[arg(long = "events-xml")]
    events_xml: Vec<PathBuf>,
    /// Kernel dump file(s)
    #[arg(long = "dump")]
    dump: Vec<PathBuf>,
    /// Directory with *.dmp files
    #[arg(long = "dump-dir")]
    dump_dir: Option<PathBuf>,
    /// Do not collect live data from this machine (automatic when offline files are given)
    #[arg(long)]
    no_live: bool,
    /// Reference time for the window (RFC 3339), useful for offline files
    #[arg(long)]
    now: Option<String>,
}

impl SourceArgs {
    fn has_offline(&self) -> bool {
        !self.evtx.is_empty()
            || !self.events_xml.is_empty()
            || !self.dump.is_empty()
            || self.dump_dir.is_some()
    }
}

#[derive(Args, Clone, Default)]
struct WakeFiles {
    /// Saved SleepStudy HTML report (`powercfg /sleepstudy`)
    #[arg(long)]
    sleepstudy: Option<PathBuf>,
    /// Saved `powercfg /a` output
    #[arg(long = "powercfg-a")]
    powercfg_a: Option<PathBuf>,
    /// Saved `powercfg /requests` output
    #[arg(long)]
    requests: Option<PathBuf>,
    /// Saved `powercfg /waketimers` output
    #[arg(long)]
    waketimers: Option<PathBuf>,
    /// Saved `powercfg /devicequery wake_armed` output
    #[arg(long = "wake-armed")]
    wake_armed: Option<PathBuf>,
    /// Saved `powercfg /lastwake` output
    #[arg(long)]
    lastwake: Option<PathBuf>,
}

impl WakeFiles {
    fn any(&self) -> bool {
        self.sleepstudy.is_some()
            || self.powercfg_a.is_some()
            || self.requests.is_some()
            || self.waketimers.is_some()
            || self.wake_armed.is_some()
            || self.lastwake.is_some()
    }
}

#[derive(Args)]
struct ScanArgs {
    #[command(flatten)]
    src: SourceArgs,
    #[command(flatten)]
    wake: WakeFiles,
    /// Print the full (NOT redacted) bundle as JSON — use export-ai to share
    #[arg(long)]
    json: bool,
    /// Timeline rows to print
    #[arg(long, default_value_t = 30)]
    timeline: usize,
}

#[derive(Args)]
struct BsodArgs {
    /// Dump files (default: the system minidump folder)
    files: Vec<PathBuf>,
    /// Directory with *.dmp files
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Opt in to symbol analysis; downloads PDBs from the Microsoft symbol server
    #[arg(long)]
    symbols: bool,
    /// Custom symbol path (e.g. an offline store); implies symbol analysis without network
    #[arg(long = "symbol-path")]
    symbol_path: Option<String>,
    /// Symbol cache directory
    #[arg(long = "symbol-cache")]
    symbol_cache: Option<PathBuf>,
    /// Path to cdb.exe or dbgeng.dll
    #[arg(long)]
    debugger: Option<PathBuf>,
    /// Event files used to correlate recent driver changes
    #[arg(long = "evtx")]
    evtx: Vec<PathBuf>,
    #[arg(long = "events-xml")]
    events_xml: Vec<PathBuf>,
    /// Do not query the live Windows event log for recent driver changes
    #[arg(long)]
    no_live: bool,
    /// Max newest dumps to analyze from a folder
    #[arg(long, default_value_t = 10)]
    max: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct WakeArgs {
    #[command(flatten)]
    files: WakeFiles,
    #[command(flatten)]
    src: SourceArgs,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    Md,
    Json,
    Both,
}

#[derive(Args)]
struct ExportArgs {
    #[command(flatten)]
    src: SourceArgs,
    #[command(flatten)]
    wake: WakeFiles,
    #[arg(long, value_enum, default_value_t = Format::Both)]
    format: Format,
    /// Output path without extension (default: ./wincause-report-<time>)
    #[arg(long)]
    out: Option<PathBuf>,
    /// Show the redaction table and the redacted document, then ask before saving
    #[arg(long)]
    preview: bool,
}

#[derive(Args)]
struct FixArgs {
    /// Apply one fix by id (asks for typed confirmation)
    #[arg(long)]
    apply: Option<String>,
    /// Undo a previously applied fix by journal id
    #[arg(long)]
    undo: Option<String>,
    /// Show the fix journal
    #[arg(long)]
    journal: bool,
    /// Offline: saved `powercfg /devicequery wake_armed` output (plans only)
    #[arg(long = "wake-armed")]
    wake_armed: Option<PathBuf>,
    /// Offline: assume this CrashDumpEnabled value (plans only)
    #[arg(long = "crash-dump-enabled")]
    crash_dump_enabled: Option<u32>,
}

#[derive(Args)]
struct RulesArgs {
    /// Validate a rule file
    #[arg(long)]
    check: Option<PathBuf>,
    /// List all rule ids (built-in + --rules files)
    #[arg(long)]
    list: bool,
}

// ---------------------------------------------------------------------------

struct Ctx {
    lang: Lang,
    rules: RuleSet,
}

fn tr<'a>(lang: Lang, en: &'a str, zh: &'a str) -> &'a str {
    if lang == Lang::Zh {
        zh
    } else {
        en
    }
}

fn skipped(item: &str, reason: Text, how: Text) -> SkippedItem {
    SkippedItem {
        item: item.to_string(),
        reason,
        how_to: how,
    }
}

fn elevate_hint() -> Text {
    Text::new(
        "Right-click Windows Terminal → \"Run as administrator\", then run the same wincause command again.",
        "右键 Windows 终端 →“以管理员身份运行”，然后重新执行同一条 wincause 命令。",
    )
}

fn read_text_with_warn(p: &Path, warnings: &mut Vec<String>) -> Result<String, String> {
    let bytes = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let (text, lossy) = diag_win::decode_text_file(&bytes);
    if lossy {
        warnings.push(format!(
            "{}: input contained invalid encoding bytes (replacement characters introduced); verify file encoding (UTF-8 / UTF-16 / OEM)",
            p.display()
        ));
    }
    Ok(text)
}

fn read_text(p: &Path) -> Result<String, String> {
    let mut w = Vec::new();
    read_text_with_warn(p, &mut w)
}

fn parse_now(s: &Option<String>) -> Result<chrono::DateTime<Utc>, String> {
    match s {
        Some(v) => chrono::DateTime::parse_from_rfc3339(v)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| format!("--now: {e}")),
        None => Ok(Utc::now()),
    }
}

/// Load events from offline files, or live on Windows. Applies EVTX lower bound
/// (`since - 72h` for driver-change lookback) and deduplicates overlapping sources (I6, I14).
fn load_events(
    src: &SourceArgs,
    now: chrono::DateTime<Utc>,
    live: bool,
    skipped_items: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> Result<Vec<WinEvent>, String> {
    let mut events = Vec::new();
    let days = i64::from(src.days.clamp(1, 3650));
    let evtx_since = now
        .checked_sub_signed(Duration::days(days) + Duration::hours(72))
        .unwrap_or(chrono::DateTime::<Utc>::MIN_UTC);

    for p in &src.events_xml {
        let text = read_text_with_warn(p, warnings)?;
        let mut bad = 0;
        for r in diag_core::events::parse_events_xml_multi(&text) {
            match r {
                Ok(e) => events.push(e),
                Err(_) => bad += 1,
            }
        }
        if bad > 0 {
            warnings.push(format!("{}: {bad} malformed event(s) skipped", p.display()));
        }
    }
    for p in &src.evtx {
        let (mut v, stats) = diag_core::events::evtx_file::read_evtx_file(p, Some(evtx_since))?;
        if stats.record_errors > 0 {
            warnings.push(format!(
                "{}: {} unreadable record(s)",
                p.display(),
                stats.record_errors
            ));
        }
        events.append(&mut v);
    }
    if live {
        match diag_win::query_events(src.days) {
            Ok((mut v, w)) => {
                events.append(&mut v);
                warnings.extend(w);
            }
            Err(e) => skipped_items.push(skipped(
                "Event log",
                Text::new(
                    format!("could not query the event log: {e}"),
                    format!("无法查询事件日志：{e}"),
                ),
                Text::new("", ""),
            )),
        }
    }
    Ok(deduplicate_events(events))
}

fn dump_files_from(dir: &Path, max: usize, skipped_items: &mut Vec<SkippedItem>) -> Vec<PathBuf> {
    match diag_win::list_dumps(dir) {
        Ok(mut v) => {
            v.truncate(max);
            v
        }
        Err(WinError::AccessDenied(m)) => {
            skipped_items.push(skipped(
                "Minidump folder",
                Text::new(
                    format!("{m} (reading minidumps needs administrator rights)"),
                    format!("{m}（读取小型转储需要管理员权限）"),
                ),
                elevate_hint(),
            ));
            Vec::new()
        }
        Err(WinError::NotFound(_)) => Vec::new(),
        Err(e) => {
            skipped_items.push(skipped(
                "Minidump folder",
                Text::new(e.to_string(), e.to_string()),
                Text::new("", ""),
            ));
            Vec::new()
        }
    }
}

/// Stream-analyze dump files one at a time so at most one file buffer (<= 32 MiB)
/// is held in memory at once instead of buffering all dumps simultaneously (I14).
fn load_dumps(
    files: &[PathBuf],
    events: &[WinEvent],
    skipped_items: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> Vec<DumpAnalysis> {
    let incidents = diag_core::timeline::incidents_from_events(events);
    let mut ok = Vec::new();
    for p in files {
        let path_str = p.display().to_string();
        match diag_win::read_dump_meta(p) {
            Ok(d) => {
                let crash_time = diag_core::dump::parse_header(&d.bytes)
                    .ok()
                    .and_then(|h| h.crash_time);
                let changed = crash_time
                    .map(|t| {
                        diag_core::timeline::changed_driver_names_before(
                            &incidents,
                            t,
                            Duration::hours(72),
                        )
                    })
                    .unwrap_or_default();
                match diag_core::dump::analyze_dump_bytes_with_size(
                    &path_str,
                    &d.bytes,
                    d.file_size,
                    d.truncated,
                    &changed,
                ) {
                    Ok(a) => ok.push(a),
                    Err(e) => warnings.push(format!("{path_str}: {e}")),
                }
                // `d.bytes` drops immediately here before the next dump is read.
            }
            Err(WinError::AccessDenied(m)) => {
                skipped_items.push(skipped("Minidump", Text::new(m.clone(), m), elevate_hint()))
            }
            Err(e) => warnings.push(format!("{path_str}: {e}")),
        }
    }
    ok
}

/// Build WakeInputs from saved files and/or live collection, recording explicit
/// collection status for every source and skipped items for JSON visibility (S12).
fn load_wake(
    files: &WakeFiles,
    live: bool,
    days: u32,
    skipped_items: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> Result<Option<WakeInputs>, String> {
    let mut w = WakeInputs::default();
    let mut wake_skipped: Vec<SkippedItem> = Vec::new();
    if let Some(p) = &files.powercfg_a {
        w.capabilities = Some(pc::parse_available_sleep_states(&read_text_with_warn(
            p, warnings,
        )?));
    }
    if let Some(p) = &files.sleepstudy {
        let rep = sleepstudy::parse_sleepstudy(&read_text_with_warn(p, warnings)?);
        w.sleepstudy_status = Some(if rep.sessions.is_empty() {
            SourceStatus::Empty
        } else {
            SourceStatus::Collected
        });
        w.sleepstudy = Some(rep);
    }
    if let Some(p) = &files.requests {
        let reqs = pc::parse_requests(&read_text_with_warn(p, warnings)?);
        w.requests_status = Some(if reqs.is_empty() {
            SourceStatus::Empty
        } else {
            SourceStatus::Collected
        });
        w.requests = Some(reqs);
    }
    if let Some(p) = &files.waketimers {
        let tms = pc::parse_waketimers(&read_text_with_warn(p, warnings)?);
        w.wake_timers_status = Some(if tms.is_empty() {
            SourceStatus::Empty
        } else {
            SourceStatus::Collected
        });
        w.waketimers = Some(tms);
    }
    if let Some(p) = &files.wake_armed {
        let armed = pc::parse_wake_armed(&read_text_with_warn(p, warnings)?);
        w.wake_armed_status = Some(if armed.is_empty() {
            SourceStatus::Empty
        } else {
            SourceStatus::Collected
        });
        w.wake_armed = Some(armed);
    }
    if let Some(p) = &files.lastwake {
        let lw = pc::parse_lastwake(&read_text_with_warn(p, warnings)?);
        w.lastwake_status = Some(if lw.is_unhelpful() {
            SourceStatus::Empty
        } else {
            SourceStatus::Collected
        });
        w.lastwake = Some(lw);
    }
    if live {
        let admin = diag_win::is_elevated();
        if w.capabilities.is_none() {
            w.capabilities = diag_win::sleep_capabilities().ok().or_else(|| {
                diag_win::powercfg(&["/a"])
                    .ok()
                    .map(|t| pc::parse_available_sleep_states(&t))
            });
        }
        let mut try_pc = |args: &[&str], needs_admin: bool| -> (Option<String>, SourceStatus) {
            if needs_admin && !admin {
                let sk = skipped(
                    &format!("powercfg {}", args.join(" ")),
                    Text::new("needs administrator rights", "需要管理员权限"),
                    elevate_hint(),
                );
                wake_skipped.push(sk.clone());
                skipped_items.push(sk);
                return (None, SourceStatus::NotCollected);
            }
            match diag_win::powercfg(args) {
                Ok(t) => (Some(t), SourceStatus::Collected),
                Err(WinError::AccessDenied(_)) => {
                    let sk = skipped(
                        &format!("powercfg {}", args.join(" ")),
                        Text::new("needs administrator rights", "需要管理员权限"),
                        elevate_hint(),
                    );
                    wake_skipped.push(sk.clone());
                    skipped_items.push(sk);
                    (None, SourceStatus::NotCollected)
                }
                Err(e) => {
                    warnings.push(e.to_string());
                    (None, SourceStatus::Failed)
                }
            }
        };
        if w.requests.is_none() {
            let (raw, st) = try_pc(&["/requests"], true);
            w.requests = raw.map(|t| pc::parse_requests(&t));
            w.requests_status = Some(match (&w.requests, st) {
                (Some(v), _) if v.is_empty() => SourceStatus::Empty,
                (Some(_), _) => SourceStatus::Collected,
                (None, s) => s,
            });
        }
        if w.waketimers.is_none() {
            let (raw, st) = try_pc(&["/waketimers"], true);
            w.waketimers = raw.map(|t| pc::parse_waketimers(&t));
            w.wake_timers_status = Some(match (&w.waketimers, st) {
                (Some(v), _) if v.is_empty() => SourceStatus::Empty,
                (Some(_), _) => SourceStatus::Collected,
                (None, s) => s,
            });
        }
        if w.wake_armed.is_none() {
            let (raw, st) = try_pc(&["/devicequery", "wake_armed"], false);
            w.wake_armed = raw.map(|t| pc::parse_wake_armed(&t));
            w.wake_armed_status = Some(match (&w.wake_armed, st) {
                (Some(v), _) if v.is_empty() => SourceStatus::Empty,
                (Some(_), _) => SourceStatus::Collected,
                (None, s) => s,
            });
        }
        if w.lastwake.is_none() {
            let (raw, st) = try_pc(&["/lastwake"], false);
            w.lastwake = raw.map(|t| pc::parse_lastwake(&t));
            w.lastwake_status = Some(match (&w.lastwake, st) {
                (Some(lw), _) if lw.is_unhelpful() => SourceStatus::Empty,
                (Some(_), _) => SourceStatus::Collected,
                (None, s) => s,
            });
        }
        if w.sleepstudy.is_none() {
            if admin {
                let tmp_root = std::env::temp_dir();
                match diag_win::generate_sleepstudy(&tmp_root, days) {
                    Ok(report_text) => {
                        let rep = sleepstudy::parse_sleepstudy(&report_text);
                        w.sleepstudy_status = Some(if rep.sessions.is_empty() {
                            SourceStatus::Empty
                        } else {
                            SourceStatus::Collected
                        });
                        w.sleepstudy = Some(rep);
                    }
                    Err(e) => {
                        warnings.push(format!("SleepStudy: {e}"));
                        w.sleepstudy_status = Some(SourceStatus::Failed);
                    }
                }
            } else {
                let sk = skipped(
                    "powercfg /sleepstudy",
                    Text::new(
                        "needs administrator rights; on Modern Standby laptops this is the main source for standby drain and wake culprits",
                        "需要管理员权限；在现代待机笔记本上，它是判断待机耗电和唤醒元凶的主要来源",
                    ),
                    elevate_hint(),
                );
                wake_skipped.push(sk.clone());
                skipped_items.push(sk);
                w.sleepstudy_status = Some(SourceStatus::NotCollected);
            }
        }
    }
    w.skipped = wake_skipped;
    let any = w.capabilities.is_some()
        || w.sleepstudy.is_some()
        || w.requests.is_some()
        || w.waketimers.is_some()
        || w.wake_armed.is_some()
        || w.lastwake.is_some()
        || !w.skipped.is_empty();
    Ok(any.then_some(w))
}

/// Full collection used by scan / export-ai.
fn collect(
    src: &SourceArgs,
    wake: &WakeFiles,
    with_fix_context: bool,
) -> Result<(AnalysisInput, Vec<String>), String> {
    let live = !src.no_live && !src.has_offline() && !wake.any();
    if live && !diag_win::is_supported() {
        return Err("Live collection needs Windows. Pass offline inputs instead, e.g. --events-xml System.xml --dump crash.dmp --sleepstudy report.html (see --help).".into());
    }
    let mut skipped_items = Vec::new();
    let mut warnings = Vec::new();
    let now = parse_now(&src.now)?;
    let events = load_events(src, now, live, &mut skipped_items, &mut warnings)?;

    let mut dump_files: Vec<PathBuf> = src.dump.clone();
    if let Some(d) = &src.dump_dir {
        dump_files.extend(dump_files_from(d, 10, &mut skipped_items));
    }
    let mut system = None;
    let mut fix_context = None;
    if live {
        if let Ok(dir) = diag_win::minidump_dir() {
            dump_files.extend(dump_files_from(&dir, 10, &mut skipped_items));
        }
        system = diag_win::system_summary().ok();
    }
    let dumps = load_dumps(&dump_files, &events, &mut skipped_items, &mut warnings);
    let wake_inputs = load_wake(wake, live, src.days, &mut skipped_items, &mut warnings)?;
    if with_fix_context && live {
        let dump_state = diag_win::crash_dump_state();
        let legacy_val = match &dump_state {
            CrashDumpState::Present { value } => Some(*value),
            _ => None,
        };
        fix_context = Some(FixContext {
            crash_dump_enabled: legacy_val,
            crash_dump_state: Some(dump_state),
            minidump_count: system
                .as_ref()
                .and_then(|s: &diag_core::SystemSummary| s.minidump_count),
            backup_dir: diag_win::admin_state_dir()
                .join("backup")
                .display()
                .to_string(),
            stamp: now.format("%Y%m%d-%H%M%S%3f").to_string(),
            ..Default::default()
        });
    }
    Ok((
        AnalysisInput {
            events,
            dumps,
            wake: wake_inputs,
            system,
            skipped: skipped_items,
            warnings: warnings.clone(),
            now: Some(now),
            window_days: i64::from(src.days),
            fix_context,
        },
        warnings,
    ))
}

fn print_warnings(w: &[String]) {
    for x in w {
        eprintln!("warning: {x}");
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_scan(ctx: &Ctx, a: &ScanArgs) -> Result<(), String> {
    let (input, warnings) = collect(&a.src, &a.wake, true)?;
    print_warnings(&warnings);
    let b = analyze(input, &ctx.rules, &TimelineConfig::default());
    if a.json {
        println!("{}", report::render_json(&b));
        eprintln!(
            "{}",
            tr(
                ctx.lang,
                "note: this JSON is NOT redacted. Use `wincause export-ai` to share.",
                "注意：此 JSON 未脱敏。如需分享请使用 `wincause export-ai`。"
            )
        );
    } else {
        print!("{}", report::render_terminal(&b, ctx.lang, a.timeline));
        if !b.fixes.is_empty() {
            println!(
                "{}",
                tr(
                    ctx.lang,
                    "Safe fixes are available: run `wincause fix`.",
                    "有可用的安全修复：运行 `wincause fix`。"
                )
            );
        }
        println!(
            "{}",
            tr(
                ctx.lang,
                "Share a privacy-safe report: `wincause export-ai --preview`",
                "生成可安全分享的报告：`wincause export-ai --preview`"
            )
        );
    }
    Ok(())
}

fn cmd_bsod(ctx: &Ctx, a: &BsodArgs) -> Result<(), String> {
    let mut skipped_items = Vec::new();
    let mut warnings = Vec::new();
    let src = SourceArgs {
        evtx: a.evtx.clone(),
        events_xml: a.events_xml.clone(),
        days: 30,
        ..Default::default()
    };
    // Do not mix local live Windows driver changes into explicit external dump files (I6).
    let explicit_dumps = !a.files.is_empty() || a.dir.is_some();
    let live_events = diag_win::is_supported()
        && !a.no_live
        && !explicit_dumps
        && a.evtx.is_empty()
        && a.events_xml.is_empty();
    let events = load_events(
        &src,
        Utc::now(),
        live_events,
        &mut skipped_items,
        &mut warnings,
    )?;
    let mut files = a.files.clone();
    if let Some(d) = &a.dir {
        files.extend(dump_files_from(d, a.max, &mut skipped_items));
    }
    if files.is_empty() {
        if !diag_win::is_supported() {
            return Err("Give dump files to analyze, e.g. `wincause bsod C:\\path\\to\\121526-9171-01.dmp`.".into());
        }
        let dir = diag_win::minidump_dir().map_err(|e| e.to_string())?;
        files = dump_files_from(&dir, a.max, &mut skipped_items);
        if files.is_empty() && skipped_items.is_empty() {
            println!(
                "{} {}",
                tr(
                    ctx.lang,
                    "No minidumps found in",
                    "未在以下位置找到小型转储："
                ),
                dir.display()
            );
            if diag_win::crash_dump_setting() == Some(0) {
                println!(
                    "{}",
                    tr(
                        ctx.lang,
                        "Crash dumps are disabled. `wincause fix` can enable small memory dumps.",
                        "崩溃转储已关闭。`wincause fix` 可以开启小内存转储。"
                    )
                );
            }
        }
    }
    let mut dumps = load_dumps(&files, &events, &mut skipped_items, &mut warnings);
    let want_symbols = a.symbols || a.symbol_path.is_some();
    if want_symbols {
        let opts = diag_win::SymbolOptions {
            allow_network: a.symbols,
            cache_dir: a
                .symbol_cache
                .clone()
                .unwrap_or_else(|| diag_win::state_dir().join("symbols")),
            symbol_path: a.symbol_path.clone(),
            debugger: a.debugger.clone(),
            timeout_secs: 600,
        };
        let effective = opts.effective_symbol_path().map_err(|e| e.to_string())?;
        if opts.allow_network {
            eprintln!(
                "{} {}",
                tr(
                    ctx.lang,
                    "Symbol mode: downloading symbols from the Microsoft symbol server via",
                    "符号模式：将通过以下符号路径从微软符号服务器下载符号："
                ),
                effective
            );
        }
        for d in &mut dumps {
            match diag_win::symbol_analysis(Path::new(&d.file), &opts) {
                Ok(s) => {
                    if !s.is_verified() || !s.matches_dump_code(d.dump.header.bugcheck_code) {
                        warnings.push(format!(
                            "{}: debugger ran but did not produce a verified matching module attribution; keeping offline evidence tier",
                            d.file
                        ));
                    } else {
                        d.tier = diag_core::EvidenceTier::SymbolVerified;
                    }
                    d.symbol = Some(s);
                }
                Err(e) => warnings.push(format!("{}: symbol analysis failed: {e}", d.file)),
            }
        }
    }
    print_warnings(&warnings);
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&dumps).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", report::render_dumps_terminal(&dumps, ctx.lang));
        for k in &skipped_items {
            println!(
                "- {}: {} {}",
                k.item,
                k.reason.get(ctx.lang),
                k.how_to.get(ctx.lang)
            );
        }
        if !want_symbols && !dumps.is_empty() {
            println!(
                "{}",
                tr(
                    ctx.lang,
                    "For a symbol-verified result (MODULE_NAME, real call stack) run: wincause bsod --symbols  (needs Debugging Tools for Windows; downloads symbols)",
                    "如需符号验证结果（MODULE_NAME、真实调用栈），请运行：wincause bsod --symbols（需要安装 Debugging Tools for Windows，会下载符号）"
                )
            );
        }
    }
    Ok(())
}

fn cmd_wake(ctx: &Ctx, a: &WakeArgs) -> Result<(), String> {
    let (input, warnings) = collect(&a.src, &a.files, true)?;
    print_warnings(&warnings);
    let b = analyze(input, &ctx.rules, &TimelineConfig::default());
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&b.wake).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", report::render_wake_terminal(&b, ctx.lang));
        let wake_has_skipped = b
            .wake
            .as_ref()
            .map(|w| !w.skipped.is_empty())
            .unwrap_or(false);
        if !wake_has_skipped {
            for k in &b.skipped {
                println!(
                    "- {}: {} {}",
                    k.item,
                    k.reason.get(ctx.lang),
                    k.how_to.get(ctx.lang)
                );
            }
        }
    }
    Ok(())
}

fn confirm_line(prompt: &str) -> Option<String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return None;
    }
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    Some(line.trim().to_string())
}

fn sanitize_preview_value(cat: Category, original: &str) -> String {
    if cat == Category::Secret {
        return format!("<secret masked, {} chars>", original.chars().count());
    }
    original
        .chars()
        .map(|c| {
            if c.is_control() {
                format!("\\x{:02x}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Write all target files atomically using sibling temp files + fsync + rename so
/// `Format::Both` never updates one file while failing on the other (I16).
fn write_files_atomic(targets: &[(PathBuf, &str)], refuse_overwrite: bool) -> Result<(), String> {
    for (p, _) in targets {
        if p.is_dir() {
            return Err(format!("{}: target path is a directory", p.display()));
        }
        if refuse_overwrite && p.exists() {
            return Err(format!(
                "{}: target file already exists; pass --out with a new path",
                p.display()
            ));
        }
    }
    let stamp = format!(
        "p{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (idx, (dest, content)) in targets.iter().enumerate() {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
        }
        let mut tmp_os = dest.as_os_str().to_os_string();
        tmp_os.push(format!(".wincause-tmp-{stamp}-{idx}"));
        let tmp = PathBuf::from(tmp_os);
        let write_res = (|| -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.flush()?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            for (old_tmp, _) in &staged {
                let _ = std::fs::remove_file(old_tmp);
            }
            return Err(format!("{}: {e}", dest.display()));
        }
        staged.push((tmp, dest.clone()));
    }
    let mut committed: Vec<PathBuf> = Vec::new();
    for (tmp, dest) in &staged {
        if let Err(e) = std::fs::rename(tmp, dest) {
            for (rem_tmp, _) in &staged {
                let _ = std::fs::remove_file(rem_tmp);
            }
            for done in &committed {
                let _ = std::fs::remove_file(done);
            }
            return Err(format!("{}: {e}", dest.display()));
        }
        committed.push(dest.clone());
    }
    Ok(())
}

fn append_ext(base: &Path, ext: &str) -> PathBuf {
    let suffix = format!(".{ext}");
    let s = base.as_os_str().to_string_lossy();
    if s.to_ascii_lowercase().ends_with(&suffix) {
        base.to_path_buf()
    } else {
        let mut os = base.as_os_str().to_os_string();
        os.push(&suffix);
        PathBuf::from(os)
    }
}

fn cmd_export(ctx: &Ctx, a: &ExportArgs) -> Result<(), String> {
    // Enforce interactive terminal BEFORE printing any preview originals so redirected
    // stdout can never capture unredacted preview rows (S5).
    if a.preview && (!std::io::stdin().is_terminal() || !std::io::stdout().is_terminal()) {
        return Err(tr(
            ctx.lang,
            "--preview requires an interactive terminal on both stdin and stdout so originals cannot be redirected to a file",
            "--preview 必须在交互式终端（stdin 与 stdout 均为终端）中运行，避免原始值被重定向保存",
        )
        .into());
    }
    let (input, warnings) = collect(&a.src, &a.wake, true)?;
    print_warnings(&warnings);
    let b: DiagnosticBundle = analyze(input, &ctx.rules, &TimelineConfig::default());
    let exp = report::build_export(&b, diag_win::redaction_context(), ctx.lang)
        .map_err(|e| e.to_string())?;
    let audit = exp.bundle.redaction.clone().unwrap();
    let is_default_out = a.out.is_none();
    let base = a.out.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "wincause-report-{}-p{}",
            Utc::now().format("%Y%m%d-%H%M%S%3f"),
            std::process::id()
        ))
    });

    if a.preview {
        println!(
            "== {} ==",
            tr(
                ctx.lang,
                "Redaction preview (originals shown only in terminal; secrets masked, never saved)",
                "脱敏预览（原始值仅在终端显示；密钥已遮罩，不会保存）"
            )
        );
        println!(
            "{:<14} {:<16} {:>5}  original",
            "category", "placeholder", "count"
        );
        for r in &exp.preview {
            println!(
                "{:<14} {:<16} {:>5}  {}",
                r.category.name(),
                r.placeholder,
                r.occurrences,
                sanitize_preview_value(r.category, &r.original)
            );
        }
        println!();
        // Preview the actual selected output format(s) instead of always previewing Markdown only (S5).
        if matches!(a.format, Format::Md | Format::Both) {
            println!("== Markdown ==");
            println!("{}", exp.markdown);
        }
        if matches!(a.format, Format::Json | Format::Both) {
            println!("== JSON ==");
            println!("{}", exp.json);
        }
    }
    println!(
        "{}: {} · {}: {}",
        tr(ctx.lang, "Replacements", "替换数"),
        audit.total_replacements,
        tr(ctx.lang, "residual self-check", "残留自检"),
        if audit.residual_check_passed {
            tr(ctx.lang, "passed", "通过")
        } else {
            tr(ctx.lang, "FAILED – export blocked", "未通过——已阻断导出")
        }
    );
    // Hard fail-closed: NEVER write shareable files when residual self-check fails (S5).
    if !audit.residual_check_passed {
        let cats = audit.residual_categories.join(", ");
        eprintln!(
            "{}: {cats}",
            tr(
                ctx.lang,
                "residual self-check flagged categories",
                "残留自检命中的类别"
            )
        );
        return Err(tr(
            ctx.lang,
            "refusing to write shareable export files because the residual self-check failed",
            "残留自检未通过，已拒绝写入可分享导出文件",
        )
        .into());
    }
    if a.preview {
        let accepted = match confirm_line(tr(
            ctx.lang,
            "Save these files? [y/N] ",
            "保存这些文件？[y/N] ",
        )) {
            Some(ans) => {
                ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") || ans == "是"
            }
            None => false,
        };
        if !accepted {
            println!("{}", tr(ctx.lang, "Not saved.", "未保存。"));
            return Ok(());
        }
    }
    let mut targets: Vec<(PathBuf, &str)> = Vec::new();
    if matches!(a.format, Format::Md | Format::Both) {
        targets.push((append_ext(&base, "md"), &exp.markdown));
    }
    if matches!(a.format, Format::Json | Format::Both) {
        targets.push((append_ext(&base, "json"), &exp.json));
    }
    write_files_atomic(&targets, is_default_out)?;
    for (p, _) in targets {
        println!("{} {}", tr(ctx.lang, "Wrote", "已写入"), p.display());
    }
    Ok(())
}

fn print_plan(f: &FixAction, lang: Lang) {
    println!("[{}] {}", f.id, f.title.get(lang));
    println!("    {}", f.why.get(lang));
    if f.requires_admin {
        println!(
            "    {}",
            tr(lang, "requires administrator", "需要管理员权限")
        );
    }
    if let Some(op) = &f.operation {
        let (before, after) = op.state_diff_summary();
        println!(
            "    {} {before} -> {after}",
            tr(lang, "change:", "状态变更：")
        );
    }
    for c in &f.backup {
        println!("    {} {}", tr(lang, "backup:", "备份："), c.display());
    }
    for c in &f.steps {
        println!("    {} {}", tr(lang, "run:   ", "执行："), c.display());
    }
    for c in &f.undo {
        println!("    {} {}", tr(lang, "undo:  ", "撤销："), c.display());
    }
    println!("    {}", f.notes.get(lang));
}

fn cmd_fix(ctx: &Ctx, a: &FixArgs) -> Result<(), String> {
    let lang = ctx.lang;
    let admin_dir = diag_win::admin_state_dir();
    let journal_path = diag_win::journal::journal_path(&admin_dir);
    if a.journal {
        for e in diag_win::journal::current(&journal_path).map_err(|e| e.to_string())? {
            let st = format!("{:?}", e.status).to_ascii_lowercase();
            println!(
                "{}  {}  [{}]  {}",
                e.id,
                e.time.format("%Y-%m-%d %H:%M"),
                st,
                e.title,
            );
        }
        return Ok(());
    }
    if let Some(id) = &a.undo {
        let entries = diag_win::journal::current(&journal_path).map_err(|e| e.to_string())?;
        let e = entries.iter().find(|e| &e.id == id).ok_or_else(|| {
            format!(
                "{} {id}",
                tr(lang, "no journal entry", "未找到修复日志记录")
            )
        })?;
        if e.undone || e.status == diag_win::journal::JournalStatus::Undone {
            return Err(format!(
                "{id} {}",
                tr(lang, "was already undone", "已经撤销过")
            ));
        }
        // Derive trusted undo commands and admin requirement strictly from the typed FixOperation (S6).
        let (undo_cmds, requires_admin) = diag_win::journal::trusted_undo_plan(e)?;
        if requires_admin && !diag_win::is_elevated() {
            return Err(format!(
                "{} {}",
                tr(
                    lang,
                    "This undo requires administrator rights.",
                    "该撤销操作需要管理员权限。"
                ),
                elevate_hint().get(lang)
            ));
        }
        if let Some(op) = &e.operation {
            let (before, after) = op.state_diff_summary();
            println!(
                "{} {after} -> {before}",
                tr(lang, "Reverting state:", "回滚状态：")
            );
        }
        println!(
            "{}",
            tr(
                lang,
                "These trusted undo commands will run:",
                "将执行以下受信任的撤销命令："
            )
        );
        for c in &undo_cmds {
            println!("    {}", c.display());
        }
        match confirm_line(tr(lang, "Type `undo` to confirm: ", "输入 `undo` 确认：")) {
            Some(s) if s == "undo" => {}
            None => {
                return Err(tr(
                    lang,
                    "confirmation must be typed in an interactive terminal",
                    "必须在交互式终端中手动输入确认",
                )
                .into())
            }
            _ => {
                println!("{}", tr(lang, "Cancelled.", "已取消。"));
                return Ok(());
            }
        }
        let outcome = diag_win::undo_fix_entry(id).map_err(|e| e.to_string())?;
        for r in &outcome.results {
            println!(
                "{} {} {}",
                if r.success { "OK " } else { "ERR" },
                r.command,
                r.output
            );
        }
        if let Some(je) = &outcome.journal_error {
            return Err(format!(
                "{}: {je}",
                tr(
                    lang,
                    "undo ran but updating journal failed; inspect state",
                    "撤销已执行但更新日志失败，请核对当前状态"
                )
            ));
        }
        if outcome.success {
            return Ok(());
        }
        return Err(tr(
            lang,
            "undo did not complete cleanly; see the output above",
            "撤销未能完整成功，请查看上方输出",
        )
        .into());
    }

    // Build the fix context.
    let mut fc = FixContext {
        backup_dir: admin_dir.join("backup").display().to_string(),
        stamp: Utc::now().format("%Y%m%d-%H%M%S%3f").to_string(),
        crash_dump_enabled: a.crash_dump_enabled,
        crash_dump_state: a
            .crash_dump_enabled
            .map(|value| CrashDumpState::Present { value }),
        ..Default::default()
    };
    if let Some(p) = &a.wake_armed {
        let mut w = Vec::new();
        fc.wake_armed = pc::parse_wake_armed(&read_text_with_warn(p, &mut w)?);
        print_warnings(&w);
    }
    let offline = a.wake_armed.is_some() || a.crash_dump_enabled.is_some();
    if !offline {
        if !diag_win::is_supported() {
            return Err("`fix` needs Windows. To preview plans offline pass --wake-armed FILE and/or --crash-dump-enabled N.".into());
        }
        let dump_state = diag_win::crash_dump_state();
        fc.crash_dump_enabled = match &dump_state {
            CrashDumpState::Present { value } => Some(*value),
            _ => None,
        };
        fc.crash_dump_state = Some(dump_state);
        if let Ok(dir) = diag_win::minidump_dir() {
            fc.minidump_count = diag_win::list_dumps(&dir).ok().map(|v| v.len());
        }
        fc.wake_armed = diag_win::powercfg(&["/devicequery", "wake_armed"])
            .map(|t| pc::parse_wake_armed(&t))
            .unwrap_or_default();
        // Only non-live bug checks count as rebooting BSODs for enabling minidumps (I1).
        if let Ok((events, _)) = diag_win::query_events(7) {
            fc.bugcheck_seen = diag_core::timeline::incidents_from_events(&events)
                .iter()
                .any(|i| match &i.kind {
                    diag_core::IncidentKind::BugCheck { live_dump, .. } => !*live_dump,
                    diag_core::IncidentKind::KernelPower41 { bugcheck_code, .. } => {
                        *bugcheck_code != 0
                    }
                    _ => false,
                });
        }
    }
    let fixes = diag_core::fix::suggest(&fc);
    let Some(id) = &a.apply else {
        if fixes.is_empty() {
            println!(
                "{}",
                tr(lang, "No fixes to suggest.", "没有需要建议的修复。")
            );
        }
        for f in &fixes {
            print_plan(f, lang);
            println!();
        }
        if !fixes.is_empty() {
            println!(
                "{}",
                tr(
                    lang,
                    "Apply one with: wincause fix --apply <id>",
                    "应用某项修复：wincause fix --apply <id>"
                )
            );
        }
        return Ok(());
    };
    let f = fixes.iter().find(|f| &f.id == id).ok_or_else(|| {
        format!(
            "{} {id}; {}",
            tr(lang, "unknown fix id", "未知修复 ID"),
            tr(
                lang,
                "run `wincause fix` to list them",
                "请运行 `wincause fix` 查看可用列表"
            )
        )
    })?;
    if offline {
        return Err(tr(
            lang,
            "plans built from offline inputs can only be listed, not applied",
            "基于离线输入生成的修复计划只能预览，不能执行",
        )
        .into());
    }
    if f.requires_admin && !diag_win::is_elevated() {
        return Err(format!(
            "{} {}",
            tr(
                lang,
                "This fix requires administrator rights.",
                "该修复需要管理员权限。"
            ),
            elevate_hint().get(lang)
        ));
    }
    print_plan(f, lang);
    match confirm_line(&format!(
        "{} `{}`: ",
        tr(
            lang,
            "Nothing has changed yet. To run exactly the commands above, type the fix id",
            "目前尚未做任何修改。如需执行上述命令，请输入修复 ID"
        ),
        f.id
    )) {
        Some(s) if &s == id => {}
        None => return Err(tr(
            lang,
            "confirmation must be typed in an interactive terminal; there is no flag to skip it",
            "必须在交互式终端中输入确认，且不提供跳过确认的开关",
        )
        .into()),
        _ => {
            println!(
                "{}",
                tr(
                    lang,
                    "Cancelled. Nothing was changed.",
                    "已取消，未做任何修改。"
                )
            );
            return Ok(());
        }
    }
    let out = diag_win::execute_fix(f).map_err(|e| e.to_string())?;
    for r in &out.results {
        println!(
            "{} {} {}",
            if r.success { "OK " } else { "ERR" },
            r.command,
            r.output
        );
    }
    if let Some(j) = &out.journal_id {
        println!(
            "{} wincause fix --undo {j}",
            tr(lang, "To revert:", "如需撤销：")
        );
    }
    if let Some(je) = &out.journal_error {
        eprintln!(
            "warning: {}: {je}",
            tr(
                lang,
                "journal finalization failed; save these manual undo command(s)",
                "修复日志最终状态写入失败，请保存以下手动撤销命令"
            )
        );
        for c in &f.undo {
            eprintln!("    {}", c.display());
        }
        return Err(tr(
            lang,
            "fix ran but journal status could not be finalized; see recovery instructions above",
            "修复已执行但日志状态未完成写入，请按上方提示核对或恢复",
        )
        .into());
    }
    if !out.success {
        return Err(tr(
            lang,
            "the fix did not complete; see the output above",
            "修复未能完成，请查看上方输出",
        )
        .into());
    }
    Ok(())
}

fn cmd_rules(ctx: &Ctx, a: &RulesArgs) -> Result<(), String> {
    if let Some(p) = &a.check {
        let text = read_text(p)?;
        let set = RuleSet::from_toml(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        println!("{}: {} rule(s) OK", p.display(), set.len());
    }
    if a.list || a.check.is_none() {
        for id in ctx.rules.ids() {
            println!("{id}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let lang = match cli.lang.as_str() {
        "auto" => match std::env::var("WINCAUSE_LANG") {
            Ok(v) => Lang::from_tag(&v),
            Err(_) if diag_win::ui_lang_is_chinese() => Lang::Zh,
            Err(_) => Lang::En,
        },
        other => Lang::from_tag(other),
    };
    let mut rules = RuleSet::builtin();
    for p in &cli.rules {
        match read_text(p).and_then(|t| {
            rules
                .merge_toml(&t)
                .map_err(|e| format!("{}: {e}", p.display()))
        }) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let ctx = Ctx { lang, rules };
    let res = match &cli.cmd {
        Cmd::Scan(a) => cmd_scan(&ctx, a),
        Cmd::Bsod(a) => cmd_bsod(&ctx, a),
        Cmd::Wake(a) => cmd_wake(&ctx, a),
        Cmd::ExportAi(a) => cmd_export(&ctx, a),
        Cmd::Fix(a) => cmd_fix(&ctx, a),
        Cmd::Rules(a) => cmd_rules(&ctx, a),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
