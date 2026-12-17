# wincause — Architecture & Design

> One-shot "why did my PC crash / blue-screen / wake up" diagnoser for Windows 10/11 desktop users.
> Candidate names considered: **wincause** (chosen: short, says what it does), `whycrash`, `blamescope`, `nightwake`.

## 1. Layering

```
┌──────────────────────────── diag-cli (bin: wincause) ────────────────────────────┐
│ scan | bsod | wake | export-ai | fix | rules                                      │
│ argument parsing, terminal rendering, interactive confirmation, offline inputs    │
└──────────────┬──────────────────────────────────────────────┬────────────────────┘
               │ AnalysisInput                                │ FixAction (confirmed)
┌──────────────▼──────────── diag-core (pure Rust, no OS calls) ▼───────────────────┐
│ dump/      DUMP_HEADER64 + TRIAGE_DUMP64 parser, bugcheck table, culprit ranking  │
│ events/    Event XML → WinEvent, EVTX (crate `evtx`), classifier, XPath builder   │
│ power/     powercfg text parsers, SleepStudy HTML/JSON parser, wake analyzer      │
│ timeline   incident model, de-noise (collapse repeats), crash-chain correlator    │
│ rules/     TOML knowledge base + matcher (built-in + user overrides)              │
│ redact/    deterministic redaction engine + audit + residual self-check           │
│ report/    Markdown / JSON bundle + terminal renderer                             │
│ symbols    `!analyze -v` output parser (symbol tier)                              │
│ fix        reversible fix plans (exact command + undo), never executed here       │
│ pipeline   AnalysisInput → DiagnosticBundle                                        │
└──────────────▲───────────────────────────────────────────────────────────────────┘
               │ WinEvent / bytes / text
┌──────────────┴──────────── diag-win (#[cfg(windows)], stubs elsewhere) ───────────┐
│ eventlog   EvtQuery/EvtNext/EvtRender with XPath from diag-core                   │
│ sysinfo    registry (BIOS/CPU/GPU/OS), GlobalMemoryStatusEx, GetPwrCapabilities   │
│ minidump   C:\Windows\Minidump listing, CrashControl registry, access checks      │
│ powercfg   /a /requests /waketimers /devicequery wake_armed /lastwake /sleepstudy │
│ symbols    optional DbgEng (dynamically loaded dbgeng.dll) or cdb.exe `!analyze`  │
│ fix        executes a FixAction only after CLI confirmation; journal for undo     │
│ privilege  elevation check                                                         │
└───────────────────────────────────────────────────────────────────────────────────┘
```

Rule of thumb: **anything that can be tested with bytes or text lives in diag-core.** diag-win only
gathers raw bytes/text/XML and hands them over, so ~90 % of the logic runs under `cargo test` on Linux.

## 2. Core data structures (abridged — see `crates/diag-core/src/model.rs`)

```rust
enum Confidence { Low, Medium, High }
enum EvidenceTier { EventLog, OfflineQuickCheck, StackScanHeuristic, SymbolVerified, SleepStudy, PowercfgOutput }

struct WinEvent { provider, event_id, level, channel, time: DateTime<Utc>, computer, record_id,
                  data: BTreeMap<String,String>, data_list: Vec<String> }

enum IncidentKind {          // serde-tagged "kind"
  KernelPower41 { bugcheck_code, bugcheck_params, power_button_timestamp, sleep_in_progress, .. , interpretation },
  BugCheck { code, params, dump_file, source }, DirtyShutdown, AppCrash { app, module, exception_code, .. },
  AppHang, WerReport { event_name, p1 }, GpuTdr { driver }, Whea { event_id, fatal },
  SleepEnter, ResumeFromSleep, ModernStandbyEnter, ModernStandbyExit, Wake { source },
  DriverChange, UpdateInstalled,
  // snapshot items produced by the wake analyzer
  SleepSession { drips_percent, .. }, PowerRequest, WakeTimer, WakeArmedDevice }

struct Incident  { id, time, severity, kind, provider, event_id, summary: Text, repeat_count, last_seen, snapshot }
struct CrashChain { crash_time, crash_time_exact, anchor, markers, precursors, recent_driver_changes }
struct Finding   { rule_id, incident_ids, confidence, tier, title: Text, explanation: Text, actions, evidence }
struct DumpAnalysis { file, header: DumpHeader, triage, drivers, unloaded, candidates, symbol: Option<SymbolAnalysis> }
struct WakeDiagnosis { sleep_model, sessions, low_drips_sessions, top_offenders, requests, wake_timers,
                       wake_armed, lastwake, lastwake_unhelpful }
struct DiagnosticBundle { system, incidents, chains, findings, dumps, wake, skipped, fixes, redaction }
struct FixAction { id, title, requires_admin, steps: Vec<CommandLine>, undo: Vec<CommandLine> }
```

## 3. Key design decisions

| Concern | Decision |
|---|---|
| Kernel minidumps | Hand-written `DUMP_HEADER64` + `TRIAGE_DUMP64` reader. No rust-minidump (user-mode only), no kdmp-parser (Mini type unsupported). Driver-entry stride is **self-validated** (every entry must point into the string pool and have a canonical kernel base) instead of trusting a single struct size. |
| Blame | Ranked candidates with explicit source: bugcheck-parameter address → module (documented meaning), exception address, raw stack scan (labelled *heuristic, not a call stack*). Microsoft core modules (ntoskrnl, hal, dxgkrnl, …) are never ranked as the "likely" culprit offline. Offline findings are capped at **Medium** confidence; only the symbol tier can reach High. |
| Symbol tier | Opt-in (`--symbols`). Uses `cdb.exe`/`dbgeng.dll` from Debugging Tools for Windows if present, runs `!analyze -v`, parses `MODULE_NAME / IMAGE_NAME / PROCESS_NAME / FAILURE_BUCKET_ID / STACK_TEXT`. Network access to `msdl.microsoft.com` happens only then. |
| Event 41 | `BugcheckCode` is decoded: `0` + `PowerButtonTimestamp 0` → "power was cut / hard hang, this is the *result*"; `0` + button timestamp → "user held the power button"; non-zero → BSOD that may not have produced a dump. |
| Wake | Sleep model first (`GetPwrCapabilities().AoAc` live, `powercfg /a` offline). S0ix ⇒ SleepStudy is primary; `/lastwake` is reported but flagged "expected to be empty on Modern Standby". |
| Noise | Same incident key within 60 min collapses into one row with `repeat_count`. Rules de-duplicate into one finding per rule. |
| Correlation | Crash markers (KP41, BugCheck, 6008, fatal WHEA) within 30 min form one crash; crash time = dump timestamp when available, otherwise KP41 time with a configurable boot-gap allowance; precursors = 15 min before; driver/update history = 72 h before. |
| Redaction | Ordered regex + literal passes (ASCII-safe boundaries so CJK text never shields leaks), placeholders numbered by first appearance (`<USER_1>`, `<IP4_PRIV_1>`…), so identical input ⇒ identical output. Applied structurally to user-facing fields of `DiagnosticBundle` (never corrupting schema enums, timestamps, or version numbers). A residual self-check re-scans both Markdown and JSON against all known context values, replaced originals, and residual patterns; failed checks refuse to write files silently. Originals are kept only in memory for the local preview. |
| Fixes | `FixAction` is data: exact `powercfg` / `reg` command lines plus undo lines and a `reg export` backup. CLI checks elevation upfront, prints the plan, requires typing the action id, then diag-win validates both program and argument shapes, invokes absolute `%SystemRoot%\System32\*.exe` binaries, and appends to a local journal (`fix --undo`). No `--yes` bypass exists. |
| Rules | `rules/builtin.toml` embedded with `include_str!`; user files with the same `id` override. Conditions: kinds, bugcheck/param1, provider/event id, regex on facts, numeric thresholds, related kinds in the time window, min repeat. |

## 4. Honest limits (also in README)

* Offsets come from public headers (wdbgexts.h / ntiodump.h lineage, kdmp-parser `structs.h`, Vergilius for
  `KLDR_DATA_TABLE_ENTRY`). Items marked **UNVERIFIED** in `dump/layout.rs` must be checked against real
  Windows 11 minidumps (see `docs/VERIFY_ON_WINDOWS.md`).
* Live SleepStudy collection prefers `powercfg /sleepstudy /xml` (structured XML, temporary file deleted immediately after reading) and falls back to HTML; HTML's embedded JSON is undocumented and heuristic.
* Live `EvtQuery` uses chunked XPath queries (`<= 14` conditions each) to stay under the Windows Event Log ~20-expression limit.
* `powercfg` text output is localized; parsers key on language-neutral tokens (`[DRIVER]`, `S0`, `S3`, section headers)
  and the live path prefers APIs over text where possible.
