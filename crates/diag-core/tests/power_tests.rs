//! powercfg parsers, SleepStudy parser and wake analyzer.

use std::path::PathBuf;

use diag_core::power::powercfg::*;
use diag_core::power::sleepstudy::parse_sleepstudy_html;
use diag_core::power::{analyze_wake, WakeInputs};
use diag_core::symbols::parse_analyze_output;
use diag_core::{Confidence, EvidenceTier, IncidentKind};

fn read(dir: &str, name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(dir)
            .join(name),
    )
    .unwrap()
}

#[test]
fn sleep_states_s0ix_s3_and_chinese() {
    let c = parse_available_sleep_states(&read("powercfg", "a_s0ix_en.txt"));
    assert!(c.s0_low_power_idle && !c.s3 && c.hibernate);
    assert_eq!(c.s0_network_connected, Some(true));
    assert_eq!(c.model(), SleepModel::ModernStandbyS0ix);

    let c = parse_available_sleep_states(&read("powercfg", "a_s3_en.txt"));
    assert!(!c.s0_low_power_idle && c.s3);
    assert_eq!(c.model(), SleepModel::S3);

    let c = parse_available_sleep_states(&read("powercfg", "a_s0ix_zh.txt"));
    assert!(c.s0_low_power_idle && !c.s3 && c.hibernate, "{c:?}");
    assert_eq!(c.s0_network_connected, Some(true));
}

#[test]
fn requests_waketimers_armed_lastwake() {
    let r = parse_requests(&read("powercfg", "requests.txt"));
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].category, "SYSTEM");
    assert_eq!(r[0].requester_type, "DRIVER");
    assert!(r[0].name.starts_with("Realtek High Definition Audio"));
    assert_eq!(
        r[0].detail.as_deref(),
        Some("An audio stream is currently in use.")
    );
    assert_eq!(r[1].category, "EXECUTION");
    assert_eq!(r[1].requester_type, "PROCESS");

    let t = parse_waketimers(&read("powercfg", "waketimers.txt"));
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].owner_type, "SERVICE");
    assert!(t[0].owner.ends_with("(SystemEventsBroker)"));
    assert_eq!(t[0].expires.as_deref(), Some("3:00:00 AM on 12/18/2026"));
    assert!(t[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("UpdateOrchestrator"));
    assert!(t[1].reason.is_none());
    assert!(parse_waketimers("There are no active wake timers in the system.").is_empty());

    assert_eq!(
        parse_wake_armed(&read("powercfg", "wake_armed.txt")).len(),
        3
    );
    assert!(parse_wake_armed(&read("powercfg", "wake_armed_none.txt")).is_empty());

    let lw = parse_lastwake(&read("powercfg", "lastwake_empty.txt"));
    assert_eq!(lw.history_count, Some(1));
    assert_eq!(lw.source_count, Some(0));
    assert!(lw.is_unhelpful());
    let lw = parse_lastwake(&read("powercfg", "lastwake_device.txt"));
    assert_eq!(lw.source_count, Some(1));
    assert!(lw.sources.iter().any(|s| s == "USB Composite Device"));
    assert!(!lw.is_unhelpful());
}

#[test]
fn sleepstudy_sessions_drips_and_offenders() {
    let r = parse_sleepstudy_html(&read("sleepstudy", "modern_standby_synthetic.html"));
    assert_eq!(r.parse_method, "embedded variable LocalSprData");
    assert_eq!(r.sessions.len(), 3, "{:#?}", r);
    let bad = &r.sessions[1];
    assert_eq!(bad.drips_percent, Some(31.0));
    assert_eq!(bad.sw_drips_percent, Some(34.5));
    assert_eq!(bad.duration_secs, Some(25200.0));
    assert_eq!(bad.energy_drain_mwh, Some(9100.0));
    let rate = bad.drain_rate_percent_per_hour.unwrap();
    assert!(
        (rate - 2.5).abs() < 0.01,
        "9100/52000*100/7h = 2.5 %/h, got {rate}"
    );
    assert_eq!(bad.offenders[0].name, "Microsoft Teams (ms-teams.exe)");
    assert_eq!(bad.offenders[0].active_percent, Some(58.0));
    // Wi-Fi appears in two sessions → ranked first in aggregate.
    assert_eq!(
        r.top_offenders[0].name,
        "Wi-Fi adapter (Intel(R) Wi-Fi 6E AX211)"
    );
    assert_eq!(r.top_offenders[0].active_secs, Some(3099.0));
}

#[test]
fn sleepstudy_without_data_warns() {
    let r = parse_sleepstudy_html("<html><body>no data</body></html>");
    assert!(r.sessions.is_empty());
    assert!(!r.warnings.is_empty());
    let r = parse_sleepstudy_html("<script>var x = {\"a\": {\"b\": 1}};</script>");
    assert_eq!(r.parse_method, "largest embedded object literal");
    assert!(r
        .warnings
        .iter()
        .any(|w| w.contains("no session-like objects")));
}

#[test]
fn wake_analyzer_on_s0ix_prefers_sleepstudy_and_flags_lastwake() {
    let inputs = WakeInputs {
        capabilities: Some(parse_available_sleep_states(&read(
            "powercfg",
            "a_s0ix_en.txt",
        ))),
        sleepstudy: Some(parse_sleepstudy_html(&read(
            "sleepstudy",
            "modern_standby_synthetic.html",
        ))),
        requests: Some(parse_requests(&read("powercfg", "requests.txt"))),
        waketimers: Some(parse_waketimers(&read("powercfg", "waketimers.txt"))),
        wake_armed: Some(parse_wake_armed(&read("powercfg", "wake_armed.txt"))),
        lastwake: Some(parse_lastwake(&read("powercfg", "lastwake_empty.txt"))),
    };
    let now = chrono::DateTime::from_timestamp(1_797_508_800, 0).unwrap();
    let (diag, snaps) = analyze_wake(&inputs, &[], now);
    assert_eq!(diag.sleep_model, SleepModel::ModernStandbyS0ix);
    assert_eq!(
        diag.sessions_analyzed, 2,
        "the Active session is not a sleep session"
    );
    assert_eq!(diag.low_drips_sessions.len(), 1);
    assert!(diag.lastwake_unhelpful);
    assert!(diag
        .notes
        .iter()
        .any(|n| n.en.contains("expected on Modern Standby")));
    assert!(snaps.iter().all(|s| s.snapshot));
    assert_eq!(
        snaps
            .iter()
            .filter(|s| matches!(s.kind, IncidentKind::SleepSession { .. }))
            .count(),
        2
    );
    assert_eq!(
        snaps
            .iter()
            .filter(|s| matches!(s.kind, IncidentKind::WakeArmedDevice { .. }))
            .count(),
        3
    );
    assert!(snaps.iter().any(|s| s.tier == EvidenceTier::SleepStudy));
}

#[test]
fn wake_analyzer_without_sleepstudy_on_s0ix_explains_gap() {
    let inputs = WakeInputs {
        capabilities: Some(parse_available_sleep_states(&read(
            "powercfg",
            "a_s0ix_en.txt",
        ))),
        ..Default::default()
    };
    let (diag, _) = analyze_wake(&inputs, &[], chrono::Utc::now());
    assert!(diag
        .notes
        .iter()
        .any(|n| n.en.contains("no SleepStudy report")));
}

#[test]
fn analyze_v_output_is_parsed() {
    let a = parse_analyze_output(&read("analyze", "analyze_v_9f.txt"), "cdb");
    assert_eq!(a.bugcheck_code, Some(0x9F));
    assert_eq!(a.module_name.as_deref(), Some("Netwtw10"));
    assert_eq!(a.image_name.as_deref(), Some("Netwtw10.sys"));
    assert_eq!(a.process_name.as_deref(), Some("System"));
    assert_eq!(
        a.failure_bucket_id.as_deref(),
        Some("0x9F_3_POWER_DOWN_Netwtw10_IMAGE_Netwtw10.sys")
    );
    assert_eq!(a.stack.len(), 3);
    assert!(a.stack[0].ends_with("nt!KeBugCheckEx"));
    assert_eq!(a.confidence, Confidence::High);
    assert_eq!(a.tier, EvidenceTier::SymbolVerified);

    let degraded = parse_analyze_output("*** WARNING: Unable to verify timestamp\nSymbols could not be loaded for nt\nMODULE_NAME: nt\n", "cdb");
    assert!(degraded.symbol_warnings);
    assert_eq!(degraded.confidence, Confidence::Medium);
    assert_eq!(parse_analyze_output("", "cdb").confidence, Confidence::Low);
}

#[test]
fn powercfg_no_available_states_and_chinese_waketimers_lastwake() {
    let no_sleep = "\
The following sleep states are not available on this system:
    Standby (S3)
        The system firmware does not support this standby state.
    Hibernate
        Hibernation has not been enabled.
";
    let caps = parse_available_sleep_states(no_sleep);
    assert!(!caps.s3 && !caps.s0_low_power_idle && !caps.hibernate);
    assert_eq!(caps.model(), SleepModel::Unknown);

    let wt_zh = "\
由 [SERVICE] \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe (SystemEventsBroker) 设置的计时器将于 3:00:00 2026/12/18 过期。
  原因：Windows 将执行“NT TASK\\Microsoft\\Windows\\UpdateOrchestrator\\Universal Orchestrator Start”计划任务，
  该任务要求唤醒计算机。
";
    let timers = parse_waketimers(wt_zh);
    assert_eq!(timers.len(), 1);
    assert!(
        timers[0].owner.ends_with("(SystemEventsBroker)"),
        "{:?}",
        timers[0]
    );
    assert_eq!(timers[0].expires.as_deref(), Some("3:00:00 2026/12/18"));
    let reason = timers[0].reason.as_deref().unwrap();
    assert!(reason.contains("UpdateOrchestrator") && reason.contains("唤醒计算机"));

    let lw_btn = "\
Wake History Count - 1
Wake History [0]
  Wake Source Count - 1
  Wake Source [0]
    Type: Fixed Feature
    Power Button
";
    let lw = parse_lastwake(lw_btn);
    assert!(!lw.is_unhelpful(), "{lw:?}");
    assert!(lw.sources.iter().any(|s| s == "Power Button"));

    let lw_zh = "\
唤醒历史计数 - 1
唤醒历史 [0]
  唤醒源计数 - 1
  唤醒源 [0]
    类型: 设备
    实例路径: USB\\VID_046D&PID_C52B\\5&1A2B3C4D&0&2
";
    let lw = parse_lastwake(lw_zh);
    assert!(!lw.is_unhelpful(), "{lw:?}");
    assert!(lw.sources[0].starts_with("USB\\VID_046D"));
}

#[test]
fn sleepstudy_xml_and_100ns_html_and_integer_active_type() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<SleepStudy>
  <ScenarioInstances>
    <ScenarioInstance Type="0" EntryTimestamp="2026-12-16T10:00:00Z" Duration="36000000000" LowPowerStateTime="0" EnergyChange="-5000" FullChargeCapacity="50000" />
    <ScenarioInstance Type="2" EntryTimestamp="2026-12-16T23:00:00Z" Duration="72000000000" LowPowerStateTime="21600000000" EnergyChange="-4000" FullChargeCapacity="50000">
      <TopOffenders>
        <TopOffender Name="Wi-Fi Adapter" Type="Device" ActivePercent="65" ActiveTime="46800000000" />
      </TopOffenders>
    </ScenarioInstance>
  </ScenarioInstances>
</SleepStudy>"#;
    let r = diag_core::power::sleepstudy::parse_sleepstudy(xml);
    assert_eq!(r.parse_method, "SleepStudy XML");
    assert_eq!(r.sessions.len(), 2);
    assert!((r.sessions[1].duration_secs.unwrap() - 7200.0).abs() < 0.01);
    assert!((r.sessions[1].drips_percent.unwrap() - 30.0).abs() < 0.01);
    assert!((r.sessions[1].drain_rate_percent_per_hour.unwrap() - 4.0).abs() < 0.01);

    let (diag, _) = analyze_wake(
        &WakeInputs {
            sleepstudy: Some(r),
            ..Default::default()
        },
        &[],
        chrono::Utc::now(),
    );
    assert_eq!(diag.sessions_analyzed, 1, "Type=0 Active must be excluded");
    assert_eq!(diag.low_drips_sessions.len(), 1);

    // HTML where `LocalSprData` is referenced in a function BEFORE its assignment,
    // plus DripsTime (time, not %) and 100ns Duration.
    let tricky_html = r#"<script>
      function check() { if (LocalSprData) { return 1; } }
      var LocalSprData = {"ScenarioInstances":[{"Type":2,"Duration":36000000000,"HwDripsTime":18000000000}]};
    </script>"#;
    let hr = parse_sleepstudy_html(tricky_html);
    assert_eq!(hr.parse_method, "embedded variable LocalSprData");
    assert_eq!(hr.sessions.len(), 1);
    assert!((hr.sessions[0].duration_secs.unwrap() - 3600.0).abs() < 0.01);
    assert!((hr.sessions[0].drips_percent.unwrap() - 50.0).abs() < 0.01);
}
