<div align="center">

# wincause

**Why did my PC crash, blue-screen, or wake up at 3 a.m.?**

A single-file, offline-first diagnostic CLI for Windows 10/11 written in Rust.

[![CI](https://github.com/qinl0830-maker/wincause/actions/workflows/ci.yml/badge.svg)](https://github.com/qinl0830-maker/wincause/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qinl0830-maker/wincause?include_prereleases&label=download)](https://github.com/qinl0830-maker/wincause/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE-MIT)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6.svg)](#quick-start)

**English** · [简体中文](README.zh-CN.md) · [Architecture](docs/DESIGN.md) · [Hardware Verification Checklist](docs/VERIFY_ON_WINDOWS.md)

<br />

<img src="docs/assets/demo-en.gif" alt="wincause before-and-after demo: turns Event Viewer noise, empty lastwake, and raw .dmp files into plain-language crash chains, S0ix SleepStudy offenders, and privacy-safe AI reports" width="100%" />

</div>

> **Status: v0.1 pre-release.** Core parsers, correlation, redaction, and CLI are covered by 68 automated tests on Windows x64, and non-admin live read-only commands have been smoke-tested on Windows 11. Elevated paths (real minidumps, live SleepStudy, `--symbols`, `fix --apply`) still require the hardware checklist in [docs/VERIFY_ON_WINDOWS.md](docs/VERIFY_ON_WINDOWS.md).

---

## Why wincause?

Windows already logs almost everything you need to troubleshoot crashes and phantom wake-ups, scattered across Event Viewer, `Minidump\*.dmp`, `powercfg /sleepstudy`, and registry keys. **wincause** pulls those signals into one de-noised timeline, explains them in plain English or Simplified Chinese, and exports a verified privacy-safe bundle you can paste straight into an AI assistant or tech forum.

### Four hard guarantees

| Guarantee | How wincause enforces it |
|---|---|
| **Offline by default** | Zero telemetry. No network call ever happens unless you explicitly opt in with `wincause bsod --symbols`. |
| **Never fakes a call stack** | Offline dump quick-check reads headers/drivers and maps documented address ranges, capped at **Medium** confidence. Real stacks come only from Microsoft's own `!analyze -v` via `--symbols`. |
| **Fail-closed redaction** | Deterministic placeholders (`<USER_1>`, `<HOST_1>`, `<IP4_PRIV_1>`…) with `--preview` and a residual self-check. If the self-check flags a leak, `export-ai` refuses to write files silently. |
| **Safe, reversible fixes** | `wincause fix` only lists plans. `--apply <id>` checks admin upfront, prints exact commands, requires typing the ID in an interactive terminal (no `--yes`), runs allow-listed `System32` binaries, backs up first, and journals `--undo`. |

---

## Quick start

### Option 1: Download single-file executable (no Rust needed)

Grab the latest static `wincause.exe` (zero VC++ runtime dependencies) from [**GitHub Releases**](https://github.com/qinl0830-maker/wincause/releases), or build from source below.

### Option 2: Run in PowerShell

```powershell
# Normal terminal — runs everything that does not need admin
wincause scan

# Elevated terminal (Run as administrator) — also reads Minidump, SleepStudy, /requests, /waketimers
wincause scan
wincause bsod                          # offline quick-check of %SystemRoot%\Minidump
wincause bsod --symbols                # opt-in: runs cdb.exe/dbgeng.dll !analyze -v (downloads PDBs)
wincause wake                          # S0ix vs S3, SleepStudy DRIPS/drain, wake timers & armed devices
wincause export-ai --preview           # inspect every redaction locally, then save .md + .json
wincause fix                           # list safe, reversible fixes (changes nothing)
wincause fix --apply enable-minidump   # prints backup + command + undo, asks you to type the ID
```

`--lang auto|en|zh` switches language (`auto` follows the Windows UI language or `WINCAUSE_LANG`).

### Offline analysis (from another machine or on Linux/macOS)

```bash
wevtutil qe System /f:xml /e:Events > System.xml      # on the affected Windows PC
wincause scan --events-xml System.xml --dump 121526-9171-01.dmp --now 2026-12-17T12:00:00Z
wincause wake --sleepstudy sleepstudy.xml --powercfg-a a.txt --wake-armed armed.txt
```

---

## Command overview

| Command | What it does |
|---|---|
| `wincause scan` | 7-day de-noised timeline, 15-minute crash chains, 72 h driver/update history, and plain-language findings |
| `wincause bsod` | Two-engine kernel dump analyzer: fast offline header/triage quick-check + opt-in `--symbols` debugger tier |
| `wincause wake` | Detects S0ix vs S3 first, then combines SleepStudy XML/HTML, `/requests`, `/waketimers`, `wake_armed`, and wake events |
| `wincause export-ai` | Exports a redacted, audited Markdown + JSON report for AI assistants or forums (`--preview` to verify locally) |
| `wincause fix` | Lists reversible fixes (enable 256 KB minidumps, disable wake-armed devices); `--apply` / `--undo` / `--journal` |
| `wincause rules` | Lists or validates the 40 built-in TOML rules and your custom `--rules my.toml` overrides |

<details>
<summary><strong>Preview: redaction table & reversible fix output</strong></summary>

```text
== Redaction preview (originals shown only here, never saved) ==
category       placeholder      count  original
username       <USER_1>             4  jdoe
hostname       <HOST_1>             2  DESKTOP-7Q2M9XK
ipv4_private   <IP4_PRIV_1>         1  192.168.1.23
device_id      <DEVID_1>            1  4&2c2b3a5d&0&0008
secret         <SECRET_1>           1  ghp_abcdefghijklmnopqrstuvwxyz0123456789

Replacements: 9 · residual self-check: passed
Save these files? [y/N]
```

```text
[enable-minidump] Enable small memory dumps (256 KB minidumps)
    Without a dump file the next blue screen cannot be traced to a driver.
    requires administrator
    backup: reg export HKLM\SYSTEM\CurrentControlSet\Control\CrashControl C:\Users\...\CrashControl-20261217.reg /y
    run:    reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 3 /f
    undo:   reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 7 /f
```

</details>

---

## What it catches

* **Kernel-Power 41 decoded properly** — separates `BugcheckCode = 0` (power loss, PSU, thermal trip, or hard freeze: Event 41 is the *result*, not the cause), `PowerButtonTimestamp != 0` (forced hold-down), and non-zero bug checks without blaming "Kernel-Power".
* **Crash chains & noise reduction** — collapses repeated GPU TDRs (Event 4101), WHEA 17–20 hardware warnings, and app crashes (1000/1001/1002), correlates precursors in the 15 minutes before each crash, and surfaces driver/Windows Update changes from the prior 72 hours.
* **Modern Standby (S0ix) beyond `/lastwake`** — `powercfg /lastwake` is routinely empty on S0ix laptops. wincause detects S0ix vs S3 via `GetPwrCapabilities`, parses SleepStudy XML/HTML (DRIPS residency, drain rate, top offenders), and flags empty `/lastwake` honestly.
* **Graceful without admin** — minidumps, SleepStudy, `/requests`, and `/waketimers` require elevation; unelevated runs skip them cleanly with exact elevation steps while analyzing everything else.
* **Extensible TOML knowledge base** — 40 bilingual rules in `crates/diag-core/rules/builtin.toml`; override or add rules with `--rules custom.toml` and check syntax with `wincause rules --check`.

---

## Honest comparison

| Capability | Event Viewer | Reliability Monitor | BlueScreenView / WhoCrashed | WinDbg `!analyze -v` | **wincause** |
|---|:---:|:---:|:---:|:---:|:---:|
| Correlates KP41, BSOD, TDR, WHEA, app crashes, driver/update changes | ✗ | partly | ✗ | ✗ | ✓ |
| Explains KP41 `BugcheckCode = 0` correctly | ✗ | ✗ | ✗ | n/a | ✓ |
| Offline dump bug check / params / module candidates | ✗ | ✗ | ✓ | ✓ | ✓ |
| Real symbol-resolved call stack / `MODULE_NAME` | ✗ | ✗ | WhoCrashed only | ✓ (authority) | `--symbols` via WinDbg engine |
| Sleep / wake analysis (S0ix SleepStudy + timers + armed devices) | raw events | ✗ | ✗ | ✗ | ✓ |
| Redacted + audited Markdown/JSON report for AI or forums | ✗ | ✗ | unredacted HTML | ✗ | ✓ |
| Guided reversible fixes (`--undo`) | ✗ | ✗ | ✗ | ✗ | ✓ (small allow-list) |
| Open source (MIT) | ✗ | ✗ | ✗ (freeware) | ✗ | ✓ |
| Field maturity | built in | built in | 10+ years | gold standard | **v0.1, pre-release** |

Where others are better: **WinDbg** is the authority for deep single-dump debugging (and wincause defers to its engine under `--symbols`). **BlueScreenView** has a decade of compatibility with obscure dump variants. **Event Viewer** shows every event; wincause intentionally focuses on the core crash, hardware, driver, and power events.

---

## Build from source

Requires Rust **1.89+** (`MSRV 1.89`).

```bash
cargo test --workspace --locked                                        # any OS
cargo build --release --locked -p diag-cli --target x86_64-pc-windows-msvc
```

Static single-file Windows release (no VC++ redistributable needed):

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked -p diag-cli --target x86_64-pc-windows-msvc
```

Architecture: three crates — `diag-core` (pure Rust, OS-independent parsers/correlator/rules/redactor/reporter), `diag-win` (`cfg(windows)` Win32 APIs, `EvtQuery`, registry, `powercfg`, DbgEng, fix runner), and `diag-cli` (`wincause` binary). See [docs/DESIGN.md](docs/DESIGN.md).

## Known limits

* Triage-dump offsets follow public definitions (`DUMP_HEADER64`, `KLDR_DATA_TABLE_ENTRY`) and synthetic fixtures; unverified items are tracked in [docs/VERIFY_ON_WINDOWS.md](docs/VERIFY_ON_WINDOWS.md).
* Offline module attribution is an address-range lookup, not a symbol-unwound stack. Use `--symbols` before blaming a specific vendor driver.
* Live SleepStudy prefers `powercfg /sleepstudy /xml` and falls back to HTML; SleepStudy schemas can vary across Windows builds.
* x64 dumps are fully parsed; ARM64 dumps read header fields only; 32-bit dumps are rejected with a clear message.

## License

MIT — see [LICENSE-MIT](LICENSE-MIT).
