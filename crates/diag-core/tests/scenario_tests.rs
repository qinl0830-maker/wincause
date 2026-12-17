//! End-to-end: events + dump + wake inputs → timeline, crash chains, findings,
//! fixes, and a redacted export.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use diag_core::dump::synth::SynthDump;
use diag_core::events::parse_events_xml_multi;
use diag_core::fix::FixContext;
use diag_core::pipeline::{analyze, analyze_dumps_with_events, AnalysisInput};
use diag_core::power::powercfg::*;
use diag_core::power::sleepstudy::parse_sleepstudy_html;
use diag_core::power::WakeInputs;
use diag_core::redact::RedactionContext;
use diag_core::report::{build_export, render_markdown, render_terminal};
use diag_core::rules::{RuleError, RuleSet};
use diag_core::timeline::TimelineConfig;
use diag_core::*;

fn fx(dir: &str, name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(dir)
            .join(name),
    )
    .unwrap()
}

fn now() -> DateTime<Utc> {
    "2026-12-17T12:00:00Z".parse().unwrap()
}

fn bundle() -> DiagnosticBundle {
    let events: Vec<WinEvent> = parse_events_xml_multi(&fx("events", "scenario_wevtutil.xml"))
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    let dump = SynthDump {
        bugcheck_code: 0x116,
        params: [
            0xffffc30b4c5f2010,
            0xfffff80008123456,
            0xffffffffc000009a,
            0x4,
        ],
        ..Default::default()
    }
    .with_typical_drivers()
    .build();
    let (dumps, errors) = analyze_dumps_with_events(
        &[(r"C:\Windows\Minidump\121526-9171-01.dmp".into(), dump)],
        &events,
    );
    assert!(errors.is_empty());
    let wake = WakeInputs {
        capabilities: Some(parse_available_sleep_states(&fx(
            "powercfg",
            "a_s0ix_en.txt",
        ))),
        sleepstudy: Some(parse_sleepstudy_html(&fx(
            "sleepstudy",
            "modern_standby_synthetic.html",
        ))),
        requests: Some(parse_requests(&fx("powercfg", "requests.txt"))),
        waketimers: Some(parse_waketimers(&fx("powercfg", "waketimers.txt"))),
        wake_armed: Some(parse_wake_armed(&fx("powercfg", "wake_armed.txt"))),
        lastwake: Some(parse_lastwake(&fx("powercfg", "lastwake_empty.txt"))),
        ..Default::default()
    };
    let input = AnalysisInput {
        events,
        dumps,
        wake: Some(wake),
        system: Some(SystemSummary {
            os_name: Some("Windows 11 Pro".into()),
            os_build: Some("22631.4602".into()),
            cpu: Some("AMD Ryzen 7 7800X3D 8-Core Processor".into()),
            gpus: vec![GpuInfo {
                name: "NVIDIA GeForce RTX 4090".into(),
                driver_version: Some("32.0.15.6094".into()),
                driver_date: Some("2026-11-20".into()),
            }],
            crash_dump_enabled: Some(0),
            minidump_count: Some(0),
            ..Default::default()
        }),
        skipped: vec![],
        warnings: vec![],
        now: Some(now()),
        window_days: 7,
        fix_context: Some(FixContext {
            crash_dump_enabled: Some(0),
            crash_dump_state: Some(diag_core::fix::CrashDumpState::Present { value: 0 }),
            minidump_count: Some(0),
            backup_dir: r"C:\ProgramData\wincause\backup".into(),
            stamp: "20261217-120000".into(),
            ..Default::default()
        }),
    };
    analyze(input, &RuleSet::builtin(), &TimelineConfig::default())
}

fn finding<'a>(b: &'a DiagnosticBundle, id: &str) -> Vec<&'a Finding> {
    b.findings.iter().filter(|f| f.rule_id == id).collect()
}

#[test]
fn builtin_rules_load() {
    let r = RuleSet::builtin();
    assert!(r.len() >= 35, "{}", r.len());
    assert!(r.ids().contains(&"kp41-no-bugcheck"));
}

#[test]
fn timeline_is_filtered_and_denoised() {
    let b = bundle();
    let hist: Vec<&Incident> = b.incidents.iter().filter(|i| !i.snapshot).collect();
    // The 2026-12-01 TDR is outside the 7-day window.
    assert!(hist
        .iter()
        .all(|i| i.time >= "2026-12-10T12:00:00Z".parse::<DateTime<Utc>>().unwrap()));
    let tdr = hist.iter().find(|i| i.kind.tag() == "gpu_tdr").unwrap();
    assert_eq!(tdr.repeat_count, 3);
    assert_eq!(
        tdr.last_seen.unwrap().to_rfc3339(),
        "2026-12-15T02:10:02+00:00"
    );
    let whea = hist.iter().find(|i| i.kind.tag() == "whea").unwrap();
    assert_eq!(whea.repeat_count, 6);
    // ids are sequential and sorted by time for history items
    for w in hist.windows(2) {
        assert!(w[0].time <= w[1].time);
    }
}

#[test]
fn crash_chains_link_precursors_and_driver_changes() {
    let b = bundle();
    assert_eq!(b.chains.len(), 2, "{:#?}", b.chains);
    let c = &b.chains[0];
    assert!(c.crash_time_exact, "dump timestamp available");
    assert_eq!(c.crash_time.to_rfc3339(), "2026-12-15T02:13:40+00:00");
    let anchor = b.incident(c.anchor).unwrap();
    assert!(matches!(
        anchor.kind,
        IncidentKind::BugCheck {
            source: BugCheckSource::DumpFile,
            ..
        }
    ));
    assert_eq!(c.markers.len(), 4, "dump, Event 41, 6008, 1001");
    let pre: Vec<&str> = c
        .precursors
        .iter()
        .map(|i| b.incident(*i).unwrap().kind.tag())
        .collect();
    assert_eq!(pre, vec!["gpu_tdr", "app_crash", "wer_report"]);
    let chg: Vec<&str> = c
        .recent_driver_changes
        .iter()
        .map(|i| b.incident(*i).unwrap().kind.tag())
        .collect();
    assert_eq!(chg, vec!["update_installed", "driver_change"]);

    let c2 = &b.chains[1];
    assert!(!c2.crash_time_exact, "Event 41 only");
    assert!(matches!(
        b.incident(c2.anchor).unwrap().kind,
        IncidentKind::KernelPower41 {
            interpretation: Kp41Interpretation::NoBugcheckPowerLossOrHang,
            ..
        }
    ));
}

#[test]
fn findings_match_expected_rules() {
    let b = bundle();
    let ids: Vec<&str> = b.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for want in [
        "bsod-graphics",
        "tdr-repeated",
        "app-crash-gpu-driver",
        "wer-livekernel-gpu",
        "whea-corrected-repeated",
        "kp41-no-bugcheck",
        "wake-source-device",
        "wake-source-unknown",
        "standby-low-drips",
        "power-request-keeps-awake",
        "wake-timer-update",
        "wake-timer-generic",
        "wake-armed-input-or-network",
    ] {
        assert!(ids.contains(&want), "missing {want}; got {ids:?}");
    }
    for unwanted in [
        "kp41-bugcheck-without-dump",
        "bsod-generic",
        "tdr-single",
        "standby-high-drain",
        "app-crash-generic",
    ] {
        assert!(!ids.contains(&unwanted), "unexpected {unwanted}");
    }
    // The three records of the same blue screen merge into one finding.
    let g = finding(&b, "bsod-graphics");
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].incident_ids.len(), 3);
    assert_eq!(g[0].title.en, "Graphics driver / GPU failure (0x116)");
    assert!(g[0]
        .evidence
        .iter()
        .any(|e| e.contains("offline candidate module: nvlddmkm.sys")));
    // Boosted by the nearby TDR + driver change.
    assert_eq!(finding(&b, "tdr-repeated")[0].confidence, Confidence::High);
    assert_eq!(
        finding(&b, "kp41-no-bugcheck")[0].confidence,
        Confidence::Medium
    );
    let low = finding(&b, "standby-low-drips");
    assert_eq!(low.len(), 1);
    assert_eq!(
        low[0].title.en,
        "Standby is not reaching deep sleep (DRIPS 31.0%)"
    );
    assert_eq!(low[0].tier, EvidenceTier::SleepStudy);
    // Placeholders filled from facts.
    assert_eq!(
        finding(&b, "app-crash-gpu-driver")[0].title.zh,
        "game.exe 在显卡驱动（nvwgf2umx.dll）内部崩溃"
    );
    assert_eq!(finding(&b, "power-request-keeps-awake").len(), 2);
    assert_eq!(finding(&b, "wake-armed-input-or-network").len(), 3);
}

#[test]
fn dump_candidate_was_boosted_by_driver_change_is_not_claimed() {
    // The UserPnp event names oem45.inf, not nvlddmkm.sys, so no boost may be claimed.
    let b = bundle();
    let d = &b.dumps[0];
    let top = d.top_candidate().unwrap();
    assert_eq!(top.module, "nvlddmkm.sys");
    assert!(!top.recently_changed);
    assert_eq!(top.confidence, Confidence::Medium);
}

#[test]
fn fixes_are_reversible_and_exact() {
    let b = bundle();
    let ids: Vec<&str> = b.fixes.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "enable-minidump",
            "disable-wake-hid-keyboard-device",
            "disable-wake-hid-compliant-mouse-001",
            "disable-wake-intel-r-ethernet-connection-17-i219-v",
        ]
    );
    let m = &b.fixes[0];
    assert_eq!(
        m.backup[0].display(),
        r#"reg export HKLM\SYSTEM\CurrentControlSet\Control\CrashControl C:\ProgramData\wincause\backup\CrashControl-20261217-120000.reg /y"#
    );
    assert_eq!(
        m.steps[0].display(),
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 3 /f"
    );
    assert_eq!(
        m.undo[0].display(),
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 0 /f"
    );
    let w = &b.fixes[2];
    assert_eq!(
        w.steps[0].display(),
        r#"powercfg /devicedisablewake "HID-compliant mouse (001)""#
    );
    assert_eq!(
        w.undo[0].display(),
        r#"powercfg /deviceenablewake "HID-compliant mouse (001)""#
    );
}

#[test]
fn renders_markdown_and_terminal_in_both_languages() {
    let b = bundle();
    let en = render_markdown(&b, Lang::En);
    assert!(en.contains("## Crash chains"));
    assert!(en.contains("Offline module candidates (not a call stack)"));
    assert!(en.contains("| nvlddmkm.sys | medium | no |"));
    let zh = render_markdown(&b, Lang::Zh);
    assert!(zh.contains("## 崩溃链"));
    assert!(zh.contains("现代待机"));
    let term = render_terminal(&b, Lang::Zh, 10);
    assert!(term.contains("== 结论 =="));
}

#[test]
fn export_is_redacted_deterministic_and_audited() {
    let b = bundle();
    let ctx =
        || RedactionContext::from_env([("COMPUTERNAME", "DESKTOP-7Q2M9XK"), ("USERNAME", "jdoe")]);
    let e1 = build_export(&b, ctx(), Lang::En).unwrap();
    let e2 = build_export(&b, ctx(), Lang::En).unwrap();
    assert_eq!(e1.markdown, e2.markdown);
    assert_eq!(e1.json, e2.json);
    for out in [&e1.markdown, &e1.json] {
        assert!(!out.contains("DESKTOP-7Q2M9XK"));
        assert!(!out.contains("LAPTOP-8H3K2P1"));
        assert!(!out.contains("4&2c2b3a5d"), "device instance id redacted");
    }
    let audit = e1.bundle.redaction.as_ref().unwrap();
    assert!(
        audit.residual_check_passed,
        "{:?}",
        audit.residual_categories
    );
    assert!(audit.total_replacements > 0);
    assert!(e1.markdown.contains("## Redaction audit"));
    // JSON round-trips back into a bundle.
    let back: DiagnosticBundle = serde_json::from_str(&e1.json).unwrap();
    assert_eq!(back.findings.len(), b.findings.len());
    // The bundle itself never carries the computer name; the device instance id is what gets redacted.
    assert!(
        e1.preview.iter().any(|p| p.original.contains("2c2b3a5d")),
        "{:?}",
        e1.preview
    );
}

#[test]
fn user_rules_override_and_validate() {
    let mut r = RuleSet::builtin();
    let before = r.len();
    let custom = r#"
[[rule]]
id = "kp41-no-bugcheck"
kinds = ["kernel_power_41"]
confidence = "high"
when.facts = { interpretation = "^no_bugcheck_power_loss_or_hang$" }
title.en = "Custom: check the UPS"
explain.en = "Our office PCs share a flaky UPS."

[[rule]]
id = "my-game-crash"
kinds = ["app_crash"]
when.facts = { app = "(?i)^game\\.exe$" }
title.en = "Known issue in game.exe 1.4.2"
explain.en = "Patch 1.4.3 fixes it."
"#;
    assert_eq!(r.merge_toml(custom).unwrap(), 2);
    assert_eq!(r.len(), before + 1);

    let dup = "[[rule]]\nid='a'\nkinds=['wake']\ntitle.en='x'\nexplain.en='y'\n[[rule]]\nid='a'\nkinds=['wake']\ntitle.en='x'\nexplain.en='y'\n";
    assert!(matches!(
        RuleSet::from_toml(dup),
        Err(RuleError::Duplicate(_))
    ));
    let bad_re = "[[rule]]\nid='a'\nkinds=['wake']\nwhen.facts={wake_source='('}\ntitle.en='x'\nexplain.en='y'\n";
    assert!(matches!(
        RuleSet::from_toml(bad_re),
        Err(RuleError::Regex { .. })
    ));
    let typo = "[[rule]]\nid='a'\nkinds=['wake']\nwhen.fact={wake_source='x'}\ntitle.en='x'\nexplain.en='y'\n";
    assert!(
        RuleSet::from_toml(typo).is_err(),
        "unknown keys are rejected"
    );
}

#[test]
fn offline_dump_finding_stays_capped_at_medium_even_when_merged_with_events() {
    let b = bundle();
    let g = finding(&b, "bsod-graphics");
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].tier, EvidenceTier::OfflineQuickCheck);
    assert!(
        g[0].confidence <= Confidence::Medium,
        "Red line 1 violated: offline dump finding got {:?}",
        g[0].confidence
    );
}

#[test]
fn export_preserves_four_octet_versions_and_survives_enum_collision_username() {
    let mut b = bundle();
    if let Some(sys) = &mut b.system {
        sys.bios_vendor = Some("Dell Inc.".into());
        sys.bios_version = Some("1.18.0.2".into());
        sys.gpus[0].driver_version = Some("23.60.1.2".into());
    }
    // Username matching schema enum words ("info", "high") must not break export serialization.
    let ctx =
        RedactionContext::from_env([("USERNAME", "info"), ("COMPUTERNAME", "DESKTOP-7Q2M9XK")]);
    let exp = build_export(&b, ctx, Lang::En).unwrap();
    let audit = exp.bundle.redaction.as_ref().unwrap();
    assert!(
        audit.residual_check_passed,
        "residual check failed: {:?}",
        audit.residual_categories
    );
    assert!(exp.markdown.contains("1.18.0.2"), "BIOS version lost in MD");
    assert!(exp.markdown.contains("23.60.1.2"), "GPU version lost in MD");
    assert!(exp.json.contains("1.18.0.2"), "BIOS version lost in JSON");
    assert!(exp.json.contains("23.60.1.2"), "GPU version lost in JSON");
}

#[test]
fn fixes_handle_chinese_ids_missing_dword_undo_and_command_validation() {
    use diag_core::fix::{
        suggest, validate_command, validate_undo_command, CommandLine, CrashDumpState,
    };

    let fixes = suggest(&FixContext {
        crash_dump_enabled: None,
        crash_dump_state: Some(CrashDumpState::Missing),
        minidump_count: Some(0),
        bugcheck_seen: true,
        wake_armed: vec![
            "符合 HID 标准的鼠标".into(),
            "符合 HID 标准的键盘".into(),
            "以太网控制器".into(),
        ],
        backup_dir: r"C:\Backup".into(),
        stamp: "20261217-120000".into(),
    });
    assert_eq!(fixes.len(), 4);
    // Missing CrashDumpEnabled undoes by deleting CrashDumpEnabled, never `reg import`.
    assert_eq!(
        fixes[0].undo[0].display(),
        r"reg delete HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /f"
    );

    // S8 & I13: Unknown read error OR existing Automatic dump (7) must NOT suggest `enable-minidump`.
    let unknown_fixes = suggest(&FixContext {
        crash_dump_state: Some(CrashDumpState::Unknown {
            reason: Some("access denied".into()),
        }),
        minidump_count: Some(0),
        bugcheck_seen: true,
        ..Default::default()
    });
    assert!(
        unknown_fixes.is_empty(),
        "S8: Unknown state must not emit reg delete"
    );

    let auto_dump_fixes = suggest(&FixContext {
        crash_dump_state: Some(CrashDumpState::Present { value: 7 }),
        minidump_count: Some(0),
        bugcheck_seen: true,
        ..Default::default()
    });
    assert!(
        auto_dump_fixes.is_empty(),
        "I13: Automatic dump (7) must not downgrade to 3"
    );

    // S6: validate_undo_command rejects `reg export` and `/devicedisablewake`.
    assert!(validate_undo_command(&CommandLine::new(
        "reg",
        &[
            "export",
            diag_core::fix::CRASH_CONTROL_KEY,
            r"C:\Backup\x.reg",
            "/y"
        ]
    ))
    .is_err());
    assert!(validate_undo_command(&CommandLine::new(
        "powercfg",
        &["/devicedisablewake", "Mouse"]
    ))
    .is_err());
    // All wake fix IDs must be distinct and non-empty.
    let wake_ids: std::collections::BTreeSet<&str> =
        fixes[1..].iter().map(|f| f.id.as_str()).collect();
    assert_eq!(wake_ids.len(), 3, "{:?}", fixes);

    // Every generated command must pass the allow-list validator.
    for f in &fixes {
        for c in f.backup.iter().chain(&f.steps).chain(&f.undo) {
            assert!(
                validate_command(c).is_ok(),
                "rejected valid command: {}",
                c.display()
            );
        }
    }
    // Tampered journal commands must be rejected.
    assert!(validate_command(&CommandLine::new(
        "reg",
        &["import", r"C:\Users\attacker\evil.reg"]
    ))
    .is_err());
    assert!(validate_command(&CommandLine::new(
        "reg",
        &[
            "add",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "x",
            "/t",
            "REG_SZ",
            "/d",
            "evil",
            "/f"
        ]
    ))
    .is_err());
    assert!(validate_command(&CommandLine::new("powercfg", &["/hibernate", "off"])).is_err());

    // Quotes and cmd metacharacters are properly escaped.
    let tricky = CommandLine::new("powercfg", &["/devicedisablewake", r#"Dev (A) & "B"\"#]);
    assert_eq!(
        tricky.display(),
        r#"powercfg /devicedisablewake "Dev (A) & \"B\"\\""#
    );
}

#[test]
fn timeline_handles_overnight_dump_distinct_crashes_and_exact_collapse_windows() {
    use chrono::Duration;
    use diag_core::timeline::{collapse_repeats, correlate, finalize};

    let t0: DateTime<Utc> = "2026-12-15T23:00:00Z".parse().unwrap();
    let dump = Incident {
        id: 0,
        time: t0,
        severity: Severity::Critical,
        kind: IncidentKind::BugCheck {
            code: 0x116,
            params: [Hex64(0); 4],
            dump_file: Some("a.dmp".into()),
            source: BugCheckSource::DumpFile,
            culprit: None,
            symbol_module: None,
            live_dump: false,
        },
        provider: None,
        event_id: None,
        summary: Text::new("dump", "dump"),
        repeat_count: 1,
        last_seen: None,
        occurrence_times: vec![t0],
        snapshot: false,
        tier: EvidenceTier::OfflineQuickCheck,
        source_host: None,
    };
    // Next morning (9 hours later) KP41 with same code 0x116 pairs with the overnight dump.
    let kp41_next_morning = Incident {
        id: 0,
        time: t0 + Duration::hours(9),
        severity: Severity::Critical,
        kind: IncidentKind::KernelPower41 {
            bugcheck_code: 0x116,
            bugcheck_params: [Hex64(0); 4],
            power_button_timestamp: 0,
            sleep_in_progress: 0,
            connected_standby_in_progress: false,
            interpretation: Kp41Interpretation::BugcheckRecorded,
        },
        provider: Some("Microsoft-Windows-Kernel-Power".into()),
        event_id: Some(41),
        summary: Text::new("kp41", "kp41"),
        repeat_count: 1,
        last_seen: None,
        occurrence_times: vec![t0 + Duration::hours(9)],
        snapshot: false,
        tier: EvidenceTier::EventLog,
        source_host: None,
    };
    // A second crash 15 minutes later with a DIFFERENT bug check code must NOT merge.
    let second_crash = Incident {
        id: 0,
        time: t0 + Duration::hours(9) + Duration::minutes(15),
        severity: Severity::Critical,
        kind: IncidentKind::BugCheck {
            code: 0x9F,
            params: [Hex64(0); 4],
            dump_file: None,
            source: BugCheckSource::EventLog,
            culprit: None,
            symbol_module: None,
            live_dump: false,
        },
        provider: Some("Microsoft-Windows-WER-SystemErrorReporting".into()),
        event_id: Some(1001),
        summary: Text::new("bc9f", "bc9f"),
        repeat_count: 1,
        last_seen: None,
        occurrence_times: vec![t0 + Duration::hours(9) + Duration::minutes(15)],
        snapshot: false,
        tier: EvidenceTier::EventLog,
        source_host: None,
    };
    // Sliding TDR at t0-50m and t0+5m collapses into one row, but neither timestamp is in [t0-15m, t0]!
    let tdr1 = Incident {
        id: 0,
        time: t0 - Duration::minutes(50),
        severity: Severity::Error,
        kind: IncidentKind::GpuTdr {
            driver: "nvlddmkm".into(),
        },
        provider: Some("Display".into()),
        event_id: Some(4101),
        summary: Text::new("tdr", "tdr"),
        repeat_count: 1,
        last_seen: None,
        occurrence_times: vec![t0 - Duration::minutes(50)],
        snapshot: false,
        tier: EvidenceTier::EventLog,
        source_host: None,
    };
    let mut tdr2 = tdr1.clone();
    tdr2.time = t0 + Duration::minutes(5);
    tdr2.occurrence_times = vec![t0 + Duration::minutes(5)];

    let incs = finalize(collapse_repeats(
        vec![tdr1, dump, tdr2, kp41_next_morning, second_crash],
        Duration::minutes(60),
    ));
    let chains = correlate(&incs, &TimelineConfig::default());
    assert_eq!(
        chains.len(),
        2,
        "overnight pair + distinct 0x9F crash: {chains:#?}"
    );
    assert_eq!(chains[0].markers.len(), 2);
    assert!(
        chains[0].precursors.is_empty(),
        "straddling collapsed TDR must not be treated as precursor: {:?}",
        chains[0].precursors
    );
}

#[test]
fn round2_s1_s11_s12_i1_i4_i5_i15_g8_end_to_end_regressions() {
    use chrono::Duration;

    // S1: Usernames `system` / `info` in AppCrash.fault_offset and custom rule references MUST be redacted.
    let mut b = bundle();
    b.incidents.push(Incident {
        id: 999,
        time: now(),
        severity: Severity::Error,
        kind: IncidentKind::AppCrash {
            app: "app.exe".into(),
            app_version: Some("1.2.3.4".into()),
            module: "m.dll".into(),
            module_version: None,
            exception_code: Some("system".into()),
            fault_offset: Some("info".into()),
            app_path: Some(r"C:\Users\system\app.exe".into()),
        },
        provider: Some("Application Error".into()),
        event_id: Some(1000),
        summary: Text::new("app crash", "app crash"),
        repeat_count: 1,
        last_seen: None,
        occurrence_times: vec![now()],
        snapshot: false,
        tier: EvidenceTier::EventLog,
        source_host: None,
    });
    b.findings[0]
        .references
        .push(r"C:\Users\info\private.md".into());
    let ctx =
        RedactionContext::from_env([("USERNAME", "system"), ("USERPROFILE", r"C:\Users\info")]);
    let exp = build_export(&b, ctx, Lang::En).unwrap();
    let audit = exp.bundle.redaction.as_ref().unwrap();
    assert!(
        audit.residual_check_passed,
        "{:?}",
        audit.residual_categories
    );
    let ac = exp.bundle.incidents.iter().find(|i| i.id == 999).unwrap();
    match &ac.kind {
        IncidentKind::AppCrash {
            exception_code,
            fault_offset,
            ..
        } => {
            assert_ne!(exception_code.as_deref(), Some("system"));
            assert_ne!(fault_offset.as_deref(), Some("info"));
        }
        other => panic!("{other:?}"),
    }
    assert!(!exp.json.contains(r"C:\Users\info\private.md"));

    // S11: Header-only debugger output on a dump NEVER elevates timeline incident to SymbolVerified/High.
    let mut dump_raw = SynthDump {
        bugcheck_code: 0x116,
        params: [0, 0xfffff80008123456, 0, 0],
        ..Default::default()
    }
    .with_typical_drivers();
    let mut da = diag_core::dump::analyze_dump_bytes("hdr.dmp", &dump_raw.build(), &[]).unwrap();
    da.symbol = Some(diag_core::symbols::parse_analyze_output(
        "Bugcheck Analysis\nBUGCHECK_CODE: 116\n",
        "cdb",
    ));
    let b_sym = analyze(
        AnalysisInput {
            dumps: vec![da],
            now: Some(now()),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    let gf = finding(&b_sym, "bsod-graphics");
    assert_eq!(gf.len(), 1);
    assert_eq!(gf[0].tier, EvidenceTier::OfflineQuickCheck);
    assert!(gf[0].confidence <= Confidence::Medium);

    // I1: 0x141 live dump does NOT count as a rebooting BSOD crash chain; out-of-window dump excluded.
    dump_raw.bugcheck_code = 0x141;
    let live_da =
        diag_core::dump::analyze_dump_bytes("live141.dmp", &dump_raw.build(), &[]).unwrap();
    let b_live = analyze(
        AnalysisInput {
            dumps: vec![live_da],
            now: Some(now()),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert!(
        b_live.chains.is_empty(),
        "0x141 live dump must not create a BSOD chain"
    );
    assert!(!finding(&b_live, "gpu-live-dump").is_empty());

    let old_da = diag_core::dump::analyze_dump_bytes(
        "old.dmp",
        &SynthDump {
            bugcheck_code: 0x116,
            ..Default::default()
        }
        .with_typical_drivers()
        .build(),
        &[],
    )
    .unwrap();
    let future_now: DateTime<Utc> = "2027-02-15T12:00:00Z".parse().unwrap();
    let b_old = analyze(
        AnalysisInput {
            dumps: vec![old_da],
            now: Some(future_now),
            window_days: 1,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert!(
        b_old.chains.is_empty(),
        "expired dump must not generate a crash chain"
    );
    assert!(!b_old.warnings.is_empty());

    // S12: Pure Power-Troubleshooter event input triggers WakeDiagnosis (never None).
    let wake_ev =
        diag_core::events::parse_event_xml(&fx("events", "power_troubleshooter_1.xml")).unwrap();
    let b_wake = analyze(
        AnalysisInput {
            events: vec![wake_ev],
            now: Some(now()),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    let w = b_wake
        .wake
        .as_ref()
        .expect("wake events must produce WakeDiagnosis");
    assert_eq!(w.wake_events.len(), 1);

    // I4: Two same-code KP41 crashes 10 h apart + 1 early dump produce TWO separate chains,
    // and the second KP41 still triggers `kp41-bugcheck-without-dump`.
    let t0: DateTime<Utc> = "2026-12-16T00:00:00Z".parse().unwrap();
    let mk_ev_kp41 = |t: DateTime<Utc>, code: u32, p1: u64, rid: u64| WinEvent {
        provider: "Microsoft-Windows-Kernel-Power".into(),
        event_id: 41,
        level: 1,
        channel: "System".into(),
        time: t,
        computer: Some("HOST1".into()),
        record_id: Some(rid),
        data: [
            ("BugcheckCode".into(), code.to_string()),
            ("BugcheckParameter1".into(), format!("0x{p1:x}")),
            ("PowerButtonTimestamp".into(), "0".into()),
            ("SleepInProgress".into(), "0".into()),
        ]
        .into_iter()
        .collect(),
        data_list: vec![],
    };
    let early_dump = diag_core::dump::analyze_dump_bytes(
        "early.dmp",
        &SynthDump {
            bugcheck_code: 0x116,
            filetime: diag_core::dump::utc_to_filetime(t0),
            ..Default::default()
        }
        .with_typical_drivers()
        .build(),
        &[],
    )
    .unwrap();
    let b_twice = analyze(
        AnalysisInput {
            events: vec![
                mk_ev_kp41(t0 + Duration::minutes(5), 0x116, 1, 10),
                mk_ev_kp41(t0 + Duration::hours(10), 0x116, 2, 11),
            ],
            dumps: vec![early_dump],
            now: Some(t0 + Duration::hours(12)),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert_eq!(
        b_twice.chains.len(),
        2,
        "two 10h-apart same-code KP41 must stay 2 chains"
    );
    assert_eq!(
        finding(&b_twice, "kp41-bugcheck-without-dump").len(),
        1,
        "second unpaired KP41 must still report missing dump"
    );

    // I4: Mismatched dump (0x116) must NOT suppress `kp41-bugcheck-without-dump` for 0x9F KP41.
    let diff_dump = diag_core::dump::analyze_dump_bytes(
        "d116.dmp",
        &SynthDump {
            bugcheck_code: 0x116,
            filetime: diag_core::dump::utc_to_filetime(t0),
            ..Default::default()
        }
        .with_typical_drivers()
        .build(),
        &[],
    )
    .unwrap();
    let b_diff = analyze(
        AnalysisInput {
            events: vec![mk_ev_kp41(t0 + Duration::minutes(3), 0x9F, 3, 20)],
            dumps: vec![diff_dump],
            now: Some(t0 + Duration::hours(1)),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert_eq!(b_diff.chains.len(), 2);
    assert_eq!(finding(&b_diff, "kp41-bugcheck-without-dump").len(), 1);

    // I15: Unrounded numeric thresholds (79.96 < 80.0 and 3.04 > 3.0) + TDR x2 wording + G8 custom bugcheck rule.
    let ss_edge = diag_core::power::SleepStudyReport {
        sessions: vec![diag_core::power::SleepSession {
            kind: Some("2".into()),
            duration_secs: Some(3600.0),
            drips_percent: Some(79.96),
            drain_rate_percent_per_hour: Some(3.04),
            ..Default::default()
        }],
        ..Default::default()
    };
    let b_edge = analyze(
        AnalysisInput {
            wake: Some(WakeInputs {
                capabilities: Some(diag_core::power::SleepCapabilities {
                    s0_low_power_idle: true,
                    ..Default::default()
                }),
                sleepstudy: Some(ss_edge.clone()),
                ..Default::default()
            }),
            now: Some(now()),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert_eq!(finding(&b_edge, "standby-low-drips").len(), 1);
    assert_eq!(finding(&b_edge, "standby-high-drain").len(), 1);

    // S14: S3 device must NOT trigger S0ix `standby-low-drips`.
    let b_s3 = analyze(
        AnalysisInput {
            wake: Some(WakeInputs {
                capabilities: Some(diag_core::power::SleepCapabilities {
                    s3: true,
                    ..Default::default()
                }),
                sleepstudy: Some(ss_edge),
                ..Default::default()
            }),
            now: Some(now()),
            window_days: 7,
            ..Default::default()
        },
        &RuleSet::builtin(),
        &TimelineConfig::default(),
    );
    assert!(finding(&b_s3, "standby-low-drips").is_empty());

    // G8: Custom rule matching `when.facts.bugcheck_code` suppresses `bsod-generic`.
    let mut rules = RuleSet::builtin();
    rules
        .merge_toml(
            r#"
[[rule]]
id = "custom-dead"
kinds = ["bug_check"]
when.facts = { bugcheck_code = "^0xdead$" }
title.en = "Custom 0xDEAD"
explain.en = "Explained."
"#,
        )
        .unwrap();
    let dead_dump = diag_core::dump::analyze_dump_bytes(
        "dead.dmp",
        &SynthDump {
            bugcheck_code: 0xDEAD,
            filetime: diag_core::dump::utc_to_filetime(t0),
            ..Default::default()
        }
        .with_typical_drivers()
        .build(),
        &[],
    )
    .unwrap();
    let b_custom = analyze(
        AnalysisInput {
            dumps: vec![dead_dump],
            now: Some(t0 + Duration::hours(1)),
            window_days: 7,
            ..Default::default()
        },
        &rules,
        &TimelineConfig::default(),
    );
    assert_eq!(finding(&b_custom, "custom-dead").len(), 1);
    assert!(finding(&b_custom, "bsod-generic").is_empty());
}
