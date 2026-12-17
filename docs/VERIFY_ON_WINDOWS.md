# Verification checklist for a real Windows 11 machine

Everything below was built from public documentation or synthetic fixtures and
**has not been run on real hardware**. The Linux test suite proves the parsers
behave as designed on the fixtures; it cannot prove the fixtures match what
Windows actually writes. Tick each item on a real Windows 11 (23H2/24H2) x64
machine, ideally one desktop with S3 and one Modern Standby laptop.

Legend: 🔴 = a wrong assumption gives wrong results · 🟡 = degrades gracefully (feature skipped / warning) · ⚪ = cosmetic

## A. Kernel dump quick-check (`crates/diag-core/src/dump/layout.rs`)

Get real samples: force a test bug check with `NotMyFault64.exe /crash` (Sysinternals),
with `CrashDumpEnabled=3` (small memory dump), then also with `7` (automatic).

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| A1 | `PAGEDU64` signature + on-disk `DumpType` @0xF98 for full (1) / summary kernel (2) / small triage (4) / bitmap (5/8/9/10) — record registry `CrashDumpEnabled` policy separately from on-disk `DumpType` (do not assume numeric equality) | 🔴 | `wincause bsod --json` vs WinDbg `.dumpdebug` + registry `CrashDumpEnabled`. |
| A2 | `BugCheckCode` @0x38, params @0x40.. | 🔴 | Compare with WinDbg `.bugcheck` on the same file. |
| A3 | `SystemTime` @0xFA8 (FILETIME) | 🟡 | Compare with the dump file's write time / WinDbg `.time`. |
| A4 | `TRIAGE_DUMP64` directly at 0x2000 and the `DGRT` valid marker (`TRIAGE_VALID_U32`, accepted in both byte orders) | 🔴 | `notes` must not say "triage header not found"; record which spelling matched. |
| A5 | Driver list: computed stride `0xA8` on Win10/11, `DllBase` @+0x30, `SizeOfImage` @+0x40 | 🔴 | Loaded-module list equals WinDbg `lm` (base + size), count equal. |
| A6 | Driver `TimeDateStamp` @+0x9C | 🟡 | Equal to WinDbg `lmvm <driver>` "Timestamp". |
| A7 | Unloaded-driver list: count then array at +4 or +8, 56-byte entries | 🟡 | Equal to WinDbg `lmu` unloaded list. |
| A8 | Context RIP @0x348+0xF8, exception record @0xF00 | 🟡 | RIP equals WinDbg `.cxr` / `r rip` on the dump. |
| A9 | Culprit candidate for a NotMyFault crash names `myfault.sys` with **Medium** (never High) and tier "offline quick-check" | 🔴 | `wincause bsod`. |
| A10 | A full kernel / automatic dump (`MEMORY.DMP`, many GB): only the first 32 MiB are read (`diag_win::MAX_DUMP_READ`), while `file_size` reports the true on-disk size and a truncation warning is added; header fields correct, no triage section expected | 🟡 | `wincause bsod C:\Windows\MEMORY.DMP` (elevated): fast, low memory, bug check equals WinDbg. |
| A11 | Minidump folder requires admin: non-admin run lists the item under "Skipped" with the elevation hint | 🟡 | Run `wincause bsod` / `scan` from a normal and an elevated terminal. |
| A12 | `DUMP_STRING` length unit (chars vs bytes), `DUMP_DRIVER_ENTRY64` field order (`DriverNameOffset` @+0, `LdrEntry` @+8), and `TRIAGE_DUMP64` `ContextOffset` / `ExceptionOffset` vs `DUMP_HEADER64` | 🔴 | Inspect driver list + RIP on a real Windows 11 23H2/24H2 minidump; confirm `kbdhid.sys`/`mouhid.sys`/`pdc.sys`/`cldflt.sys`/`wdiwifi.sys` are marked core; verify layout mismatch yields header-only output. |
| A13 | Live kernel dumps (`0x117`/`0x141`), undated/out-of-window dumps, 32 MiB ± 1 byte boundary, and multi-GB `MEMORY.DMP` | 🔴 | Confirm `0x117`/`0x141` never build BSOD crash chains, out-of-window/undated dumps stay excluded with warnings, truncation reports exact byte counts and decimal MiB, and streaming keeps peak memory bounded. |

## B. Symbol tier (`crates/diag-win/src/win/symbols.rs`)

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| B1 | `cdb.exe` discovered under `Windows Kits\10\Debuggers\x64` (and via `WINCAUSE_DEBUGGERS_DIR`) | 🟡 | `wincause bsod --symbols` with the SDK debuggers installed. |
| B2 | `cdb -z <dump> -y srv*<cache>*https://msdl.microsoft.com/download/symbols -c "!analyze -v; q"` output is parsed: `MODULE_NAME`, `IMAGE_NAME`, `PROCESS_NAME`, `FAILURE_BUCKET_ID`, `STACK_TEXT` | 🔴 | Compare `--json` → `symbol` with the cdb console output. |
| B3 | No network access without `--symbols` (watch with Resource Monitor / firewall log) | 🔴 | Plain `wincause bsod` must not contact msdl.microsoft.com. |
| B4 | DbgEng fallback (no cdb.exe, only SDK `dbgeng.dll`): `DebugCreate` → `OpenDumpFileWide` → `WaitForEvent` → `.logopen /u` capture | 🟡 | Rename cdb.exe temporarily; run `--symbols --debugger <path>\dbgeng.dll`. |
| B5 | OEM code page decoding of cdb output on a Chinese-locale system | ⚪ | Module names / paths with non-ASCII characters show correctly. |
| B6 | `--debugger <path>\dbgeng.dll` takes precedence even when `cdb.exe` is installed; Chinese `%TEMP%` path works via `ExecuteWide`; timeout terminates a hung debugger | 🟡 | Test under a CJK username account and with a slow/blocked symbol server. |
| B7 | Offline `--symbol-path` rejects `srv*` / `https://` / UNC without `--symbols`, ignores inherited `_NT_SYMBOL_PATH`, and produces zero outbound network packets | 🔴 | Run with Resource Monitor / firewall log; verify remote syntax errors out before launching debugger. |
| B8 | Elevated symbol discovery ignores `PATH` and `WINCAUSE_DEBUGGERS_DIR`, accepting only protected Program Files Windows Kits installs; `WaitForEvent` `S_FALSE` timeout fails instead of continuing | 🔴 | Place a dummy `cdb.exe` on user `PATH` while elevated and verify it is ignored; test blocked/slow PDB fetch and confirm no leftover temp dir. |
| B9 | Header-only, mismatched-bugcheck, or missing-PDB debugger output never elevates offline candidates to `SymbolVerified` / `High` | 🔴 | Verify `tier` remains `offline_quick_check` and concurrent runs use isolated temp directories without cross-reading logs. |

## C. Event log (`crates/diag-win/src/win/eventlog.rs`, `crates/diag-core/src/events/`)

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| C1 | Chunked XPath queries from `events::query::xpath_queries_chunked` (<= 14 conditions each) are accepted by `EvtQuery` without `ERROR_EVT_INVALID_QUERY` | 🔴 | `wincause scan --days 7` produces events; no "query failed" warning. |
| C2 | Rendered XML parses (namespaces, `UserData`, `EventData`) | 🔴 | Number of events equals `wevtutil qe System /q:"<same xpath>" /c:...`. |
| C3 | Kernel-Power 41 field names `BugcheckCode`, `BugcheckParameter1`, `PowerButtonTimestamp`, `SleepInProgress` | 🔴 | After a NotMyFault crash KP41 shows "bug check recorded" with the same code. |
| C4 | WER 1001 (`Windows Error Reporting`) positional layout: P1..P10 at data index 5.., `LiveKernelEvent` 141/117 | 🟡 | A real LiveKernelEvent/APPCRASH report shows the right event name and module. |
| C5 | `Microsoft-Windows-UserPnp` 20001/20003 data names (`DriverName`, `DeviceInstanceID`, `DriverVersion`) | 🟡 | Install/roll back a driver; timeline shows "Driver installed/updated: …". |
| C6 | `Microsoft-Windows-Power-Troubleshooter` 1 field `WakeSourceText` / `WakeSourceType` | 🟡 | Wake from S3 with the keyboard: timeline shows the device. |
| C7 | Modern Standby enter/exit (Kernel-Power 506/507) and `Microsoft-Windows-WHEA-Logger` 17–20 field names | 🟡 | On an S0ix laptop: standby sessions appear; WHEA if present. |
| C8 | Offline `.evtx` via crate `evtx` (no EVTX fixture is committed) | 🟡 | `wevtutil epl System sys.evtx` then `wincause scan --evtx sys.evtx --no-live` equals the live result. |
| C9 | Localized message text is not used anywhere (only provider/ID/data names) | ⚪ | Run on a zh-CN install; same findings as en-US. |
| C10 | EventLog 6008 data fields (reported unexpected shutdown date/time) and Application Error 1000 / Hang 1002 / WER 1001 fields on Win11 23H2/24H2 | 🟡 | Compare `wincause scan` timeline against Event Viewer details on en-US and zh-CN. |
| C11 | Isolated WHEA chunk vs `6008`/`4101`, `UserPnp 20001/20003` failed status (`InstallStatus`/`AddServiceStatus != 0`), `Power-Troubleshooter` `WakeTime`/`WakeTimerOwner`, and overlapping EVTX + XML dedup | 🔴 | Verify noisy WHEA does not evict `6008`/`4101`, failed installs do not trigger 72 h driver boosts, truncations/timeouts appear in exported `warnings`, and duplicate imports do not double-count. |
| C12 | Overnight 1-to-1 dump pairing, two same-code KP41 reboots 10 h apart, `6008` arriving before KP41, mismatched-code dump vs KP41, and folded precursor timestamps | 🔴 | Confirm each dump pairs with at most one boot, mismatched dumps never suppress `kp41-bugcheck-without-dump`, and precursors display the actual in-window hit timestamp and window length. |

## D. Power / wake (`crates/diag-core/src/power/`, `crates/diag-win/src/win/power.rs`)

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| D1 | `GetPwrCapabilities().AoAc` = Modern Standby; `SystemS3` | 🔴 | Matches `powercfg /a` on an S0ix laptop and an S3 desktop. |
| D2 | `powercfg /a` text parser on en-US **and** zh-CN output (fallback only) | 🟡 | `wincause wake --powercfg-a a.txt --no-live` on saved output from both locales. |
| D3 | `powercfg /requests` needs admin on Win11? (we assume yes and skip it unelevated) | 🟡 | Run unelevated; if it works, drop the admin requirement in the CLI. |
| D4 | `powercfg /sleepstudy /xml /output <temp> /duration <days>` (falling back to HTML on failure or 0 sessions) runs inside a per-call private temp directory removed on Drop | 🟡 | Elevated `wincause wake`; verify no unredacted `sleepstudy.*` remains in `%TEMP%` even on failure. |
| D5 | SleepStudy HTML (`LocalSprData`: Win11 `energy.dll.mui` microsecond `Duration`, `Metadata.Values` `Info.HwLowPowerStateTime`/`SwLowPowerStateTime` in 100ns, entry/exit battery capacity, states 2/3/4/5 vs 0/6/7/9/10) calibrated against same-window XML (`TopBlocker`, attribute-order independence) | 🔴 | Capture both HTML and XML from the same machine/window (S0ix + S3, battery + AC, charging, short sessions, Active vs Standby vs Shutdown). Confirm attribute reordering does not change DRIPS %, Active offenders never leak into standby top offenders, and S3 does not trigger S0ix DRIPS rules. **Highest-risk heuristic in the project.** |
| D6 | `/requests` (incl. zh-CN `执行:`), `/waketimers` (incl. Win11 zh-CN `设置的计时器在 ... 过期(位于 ... 上)。`), `/devicequery wake_armed`, `/lastwake` (incl. `Friendly Name: USB-123`), `/a` (`连接的网络`/`断开的网络`), and pure `Power-Troubleshooter` event input | 🔴 | Verify both terminal and `wake --json` distinguish `not_collected`, `failed`, `empty`, and `collected`, include `skipped` elevation hints in JSON, and never return `null` when valid wake events exist. |
| D7 | OEM code page decoding of live `powercfg` output and offline BOM-less CP936 / UTF-16 captures | 🟡 | Chinese device names decode cleanly without `U+FFFD`; garbled names warn and are blocked from generating fixes. |

## E. System info (`crates/diag-win/src/win/sysinfo.rs`)

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| E1 | BIOS vendor/version/date from `HARDWARE\DESCRIPTION\System\BIOS` | ⚪ | Equals `msinfo32`. |
| E2 | "Windows 11" shown for build ≥ 22000 (registry still says "Windows 10") | ⚪ | Header line. |
| E3 | GPU name + driver version/date via `RegEnumKeyExW` on `{4d36e968-…}` (including `0010`+ subkeys) | 🟡 | Equals Device Manager even after many driver reinstalls (`0010`+). |
| E4 | `CrashControl\CrashDumpEnabled` (`Present` / `Missing` / `Unknown`) and `MinidumpDir` (dynamic `ERROR_MORE_DATA` resize for >1024 UTF-16 units) | 🔴 | Verify `CrashDumpEnabled=7` (Automatic) with empty Minidump dir does NOT suggest downgrading to `3`; verify non-DWORD or access error never generates `reg delete`. |

## F. Fixes (`crates/diag-win/src/win/fix.rs`, `crates/diag-core/src/fix.rs`)

Run only on a test machine / VM snapshot.

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| F1 | `wincause fix` lists plans and **changes nothing** | 🔴 | Registry/`powercfg` state unchanged afterwards. |
| F2 | `--apply` requires typing the exact id in an interactive terminal; piped stdin is refused | 🔴 | `echo enable-minidump | wincause fix --apply enable-minidump` must fail. |
| F3 | `enable-minidump`: unique backup `.reg` created under `%ProgramData%\wincause\backup` (protected Admins/SYSTEM DACL, refuses overwrite/symlink) and `Pending` journal synced BEFORE `reg add`; value becomes 3 | 🔴 | Verify `icacls C:\ProgramData\wincause` grants write only to `BA`/`SY`, backup exists, and `fix-journal.jsonl` records `pending` then `applied`. |
| F4 | `disable-wake-*`: live `wake_armed` re-verified before mutation; `powercfg /devicedisablewake "<name>"` works for names with `(R)`, parentheses, quotes, trailing `\`, and `&` | 🔴 | `powercfg /devicequery wake_armed` no longer lists it; re-verify argv handling with spaces/quotes/Chinese. |
| F5 | `--undo <journal id>` derives commands strictly from typed `FixOperation` under lockfile, rejects untrusted legacy/tampered journals and corrupt/truncated JSONL lines, and restores exact previous state | 🔴 | Value/wake-armed list back to original; verify tampered user-writable directory or malformed line fails closed. |
| F6 | Unelevated `--apply` / `--undo` stops with "needs administrator" **before** prompting for confirmation; concurrent apply/undo rejected via `fix.lock` | 🟡 | |
| F7 | Chinese duplicate device prefixes (e.g. `符合 HID 标准的鼠标` / `符合 HID 标准的键盘`) get distinct IDs; confirmed-missing `CrashDumpEnabled` undoes via `reg delete`; elevated execution uses `GetSystemDirectoryW` with dynamic resize (no `SystemRoot` fallback) | 🔴 | Run `wincause fix` on zh-CN VM and verify `--undo` when `CrashDumpEnabled` was initially absent vs present vs modified externally during confirmation. |

## G. Packaging / UX

| # | Item | Risk | How to verify |
|---|------|------|---------------|
| G1 | Release `wincause.exe` is a single file < 15 MB, no VCRUNTIME dependency (`+crt-static`) | 🟡 | CI step + `dumpbin /dependents`. |
| G2 | Chinese output renders in Windows Terminal and in legacy conhost (UTF-8) | ⚪ | `wincause --lang zh scan`. If conhost shows mojibake, call `SetConsoleOutputCP(65001)` at start. |
| G3 | `--lang auto` picks Chinese on a zh-CN UI language | ⚪ | |
| G4 | SmartScreen / Defender reaction to an unsigned exe that runs `reg`/`powercfg` | 🟡 | Plan code signing before a public release. |
| G5 | Exported bundle from a real machine (incl. 4-octet driver/BIOS versions <= 255, CJK/spaced usernames, custom rules, `--format json --preview`, and redirected stdout): residual self-check passes, versions survive in both JSON and MD, redirected `--preview` refuses before printing originals, failed check never writes files, and `Both` export is atomic | 🔴 | Test `wincause export-ai --preview`, `wincause export-ai --format json --preview > out.txt` (must refuse), and inspect saved files for zero synthetic canary leaks. |
| G6 | MSRV 1.89 check on Windows with `--locked` | 🟡 | `cargo +1.89 check --workspace --all-targets --locked` on Windows x64. |
