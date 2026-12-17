//! Event XML parsing and classification.

use std::path::PathBuf;

use diag_core::events::classify::{classify, norm_exception};
use diag_core::events::query::{is_interesting, xpath_queries};
use diag_core::events::{parse_event_xml, parse_events_xml_multi};
use diag_core::*;

fn read(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/events")
            .join(name),
    )
    .unwrap()
}

fn kind_of(name: &str) -> (IncidentKind, Severity, Text) {
    classify(&parse_event_xml(&read(name)).unwrap()).expect("classified")
}

#[test]
fn parses_system_fields() {
    let ev = parse_event_xml(&read("kp41_zero.xml")).unwrap();
    assert_eq!(ev.provider, "Microsoft-Windows-Kernel-Power");
    assert_eq!(ev.event_id, 41);
    assert_eq!(ev.level, 1);
    assert_eq!(ev.channel, "System");
    assert_eq!(ev.computer.as_deref(), Some("DESKTOP-7Q2M9XK"));
    assert_eq!(ev.record_id, Some(50001));
    assert_eq!(ev.time.to_rfc3339(), "2026-12-16T23:40:05.331109200+00:00");
    assert_eq!(
        ev.get("bugcheckcode"),
        Some("0"),
        "names are case-insensitive"
    );
}

#[test]
fn kp41_zero_means_power_loss_not_cause() {
    let (k, sev, text) = kind_of("kp41_zero.xml");
    assert_eq!(sev, Severity::Critical);
    match k {
        IncidentKind::KernelPower41 {
            bugcheck_code,
            interpretation,
            power_button_timestamp,
            ..
        } => {
            assert_eq!(bugcheck_code, 0);
            assert_eq!(power_button_timestamp, 0);
            assert_eq!(
                interpretation,
                Kp41Interpretation::NoBugcheckPowerLossOrHang
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(text.en.contains("result, not a cause"));
    assert!(text.zh.contains("结果"));
}

#[test]
fn kp41_power_button_and_nonzero() {
    let (k, _, _) = kind_of("kp41_button.xml");
    assert!(matches!(
        k,
        IncidentKind::KernelPower41 {
            interpretation: Kp41Interpretation::PowerButtonHeld,
            ..
        }
    ));

    let (k, _, text) = kind_of("kp41_nonzero.xml");
    match k {
        IncidentKind::KernelPower41 {
            bugcheck_code,
            bugcheck_params,
            interpretation,
            ..
        } => {
            assert_eq!(bugcheck_code, 0x116, "decimal 278 in XML");
            assert_eq!(bugcheck_params[1].0, 0xfffff80008123456);
            assert_eq!(interpretation, Kp41Interpretation::BugcheckRecorded);
        }
        other => panic!("{other:?}"),
    }
    assert!(text.en.contains("VIDEO_TDR_FAILURE"));

    let (k, _, _) = kind_of("kp41_9f_sleep.xml");
    assert!(matches!(
        k,
        IncidentKind::KernelPower41 {
            bugcheck_code: 0x9F,
            sleep_in_progress: 4,
            ..
        }
    ));
}

#[test]
fn bugcheck_1001_param_text_is_decoded() {
    let (k, _, _) = kind_of("bugcheck_1001.xml");
    match k {
        IncidentKind::BugCheck {
            code,
            params,
            dump_file,
            source,
            ..
        } => {
            assert_eq!(code, 0x116);
            assert_eq!(params[3].0, 4);
            assert_eq!(
                dump_file.as_deref(),
                Some(r"C:\WINDOWS\Minidump\121526-9171-01.dmp")
            );
            assert_eq!(source, BugCheckSource::EventLog);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn tdr_whea_wake_driver_update() {
    assert!(
        matches!(kind_of("tdr_4101.xml").0, IncidentKind::GpuTdr { ref driver } if driver == "nvlddmkm")
    );
    let (k, sev, _) = kind_of("whea_18_fatal.xml");
    assert!(matches!(
        k,
        IncidentKind::Whea {
            whea_id: 18,
            fatal: true,
            ..
        }
    ));
    assert_eq!(sev, Severity::Critical);
    assert!(matches!(
        kind_of("whea_19_corrected.xml").0,
        IncidentKind::Whea {
            whea_id: 19,
            fatal: false,
            ..
        }
    ));
    assert!(
        matches!(kind_of("power_troubleshooter_1.xml").0, IncidentKind::Wake { source: Some(ref s), .. } if s.contains("USB Composite"))
    );
    match kind_of("userpnp_20001.xml").0 {
        IncidentKind::DriverChange {
            device,
            driver,
            version,
            success,
        } => {
            assert!(success);
            assert!(
                device.unwrap().starts_with(r"PCI\VEN_10DE&DEV_2684"),
                "XML entities decoded"
            );
            assert_eq!(driver.as_deref(), Some("oem45.inf"));
            assert_eq!(version.as_deref(), Some("32.0.15.6094"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn app_crash_named_and_positional() {
    match kind_of("app_crash_1000.xml").0 {
        IncidentKind::AppCrash {
            app,
            module,
            exception_code,
            app_path,
            ..
        } => {
            assert_eq!(app, "game.exe");
            assert_eq!(module, "nvwgf2umx.dll");
            assert_eq!(exception_code.as_deref(), Some("c0000005"));
            assert_eq!(app_path.as_deref(), Some(r"D:\Games\Game\game.exe"));
        }
        other => panic!("{other:?}"),
    }
    match kind_of("app_crash_1000_positional.xml").0 {
        IncidentKind::AppCrash {
            app,
            module,
            exception_code,
            ..
        } => {
            assert_eq!(app, "editor.exe");
            assert_eq!(module, "ntdll.dll");
            assert_eq!(exception_code.as_deref(), Some("c0000374"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(norm_exception("0xC0000005"), "c0000005");
    assert_eq!(norm_exception("-1073741819"), "c0000005");
}

#[test]
fn wer_livekernel() {
    match kind_of("wer_livekernel_141.xml").0 {
        IncidentKind::WerReport { event_name, p1 } => {
            assert_eq!(event_name, "LiveKernelEvent");
            assert_eq!(p1.as_deref(), Some("141"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn multi_event_file_survives_a_broken_record() {
    let all = parse_events_xml_multi(&read("scenario_wevtutil.xml"));
    let ok = all.iter().filter(|r| r.is_ok()).count();
    let bad = all.iter().filter(|r| r.is_err()).count();
    assert_eq!(ok, 23);
    assert_eq!(bad, 1);
}

#[test]
fn query_table_and_xpath() {
    assert!(is_interesting("Microsoft-Windows-Kernel-Power", 41));
    assert!(is_interesting("bugcheck", 1001));
    assert!(!is_interesting("Microsoft-Windows-Kernel-Power", 109));
    let q = xpath_queries(7 * 24 * 3600 * 1000);
    assert_eq!(q.len(), 2);
    let (ch, sys) = &q[0];
    assert_eq!(*ch, "System");
    assert!(sys.starts_with("*[System[("));
    assert!(sys.contains(
        "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41 or EventID=42"
    ));
    assert!(sys.ends_with("TimeCreated[timediff(@SystemTime) <= 604800000]]]"));
    assert_eq!(q[1].0, "Application");
    assert!(q[1]
        .1
        .contains("Provider[@Name='Application Error'] and (EventID=1000)"));

    let chunked = diag_core::events::query::xpath_queries_chunked(7 * 24 * 3600 * 1000);
    assert!(
        chunked.len() >= 3,
        "System query should be split across chunks: {chunked:?}"
    );
    for (_, x) in &chunked {
        let count = x.matches("Provider[@Name=").count()
            + x.matches("EventID=").count()
            + x.matches("timediff(").count();
        assert!(
            count <= diag_core::events::query::MAX_XPATH_EXPRESSIONS,
            "chunk has {count} expressions (> {}): {x}",
            diag_core::events::query::MAX_XPATH_EXPRESSIONS
        );
    }
    assert!(
        chunked
            .iter()
            .any(|(_, x)| x.contains("Provider[@Name='BugCheck']")),
        "legacy BugCheck provider should be queried"
    );
}

#[test]
fn event6008_extracts_shutdown_time_and_whea_filters_non_error_ids() {
    let xml6008 = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="EventLog" />
        <EventID>6008</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-16T08:00:05Z" />
        <Channel>System</Channel>
      </System>
      <EventData>
        <Data>23:15:10</Data>
        <Data>‎2026/‎12/‎15</Data>
      </EventData>
    </Event>"#;
    let (k, _, summary) = classify(&parse_event_xml(xml6008).unwrap()).unwrap();
    match k {
        IncidentKind::DirtyShutdown {
            reported_shutdown_time,
        } => {
            assert_eq!(
                reported_shutdown_time.as_deref(),
                Some("2026/12/15 23:15:10")
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(summary.en.contains("2026/12/15 23:15:10"));

    // Informational WHEA-Logger event (e.g., ID 1) should not be classified as hardware error.
    let whea_info = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-WHEA-Logger" />
        <EventID>1</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-16T08:00:05Z" />
        <Channel>System</Channel>
      </System>
    </Event>"#;
    assert!(classify(&parse_event_xml(whea_info).unwrap()).is_none());
}

#[test]
fn rejects_garbage() {
    assert!(parse_event_xml("<Event><System></System></Event>").is_err());
    assert!(parse_event_xml("not xml").is_err());
}

#[test]
fn round2_s1_s12_i8_g6_event_validation_pnp_failures_and_xml_recovery() {
    // S1: Non-hex FaultingOffset and ExceptionCode are rejected instead of leaking verbatim.
    let bad_app = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Application Error" />
        <EventID>1000</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-16T08:00:05Z" />
        <Channel>Application</Channel>
      </System>
      <EventData>
        <Data Name="AppName">app.exe</Data>
        <Data Name="ModuleName">mod.dll</Data>
        <Data Name="ExceptionCode">system</Data>
        <Data Name="FaultingOffset">info</Data>
      </EventData>
    </Event>"#;
    match classify(&parse_event_xml(bad_app).unwrap()).unwrap().0 {
        IncidentKind::AppCrash {
            exception_code,
            fault_offset,
            ..
        } => {
            assert!(
                exception_code.is_none(),
                "bad ExceptionCode leaked: {exception_code:?}"
            );
            assert!(
                fault_offset.is_none(),
                "bad FaultingOffset leaked: {fault_offset:?}"
            );
        }
        other => panic!("{other:?}"),
    }

    // I8: Failed UserPnp 20001/20003 does NOT count as a successful driver installation.
    let failed_pnp = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-UserPnp" />
        <EventID>20001</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-16T08:00:05Z" />
        <Channel>System</Channel>
      </System>
      <UserData>
        <InstallDeviceID>
          <DriverName>bad.sys</DriverName>
          <InstallStatus>0x80070005</InstallStatus>
        </InstallDeviceID>
      </UserData>
    </Event>"#;
    let (k, _, _) = classify(&parse_event_xml(failed_pnp).unwrap()).unwrap();
    assert!(matches!(
        k,
        IncidentKind::DriverChange { success: false, .. }
    ));
    assert!(!k.is_change());

    // S12: Power-Troubleshooter V3 extracts WakeTime, WakeSourceType, WakeTimerOwner, WakeTimerContext.
    let wake_v3 = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Power-Troubleshooter" />
        <EventID>1</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-16T08:05:00Z" />
        <Channel>System</Channel>
      </System>
      <EventData>
        <Data Name="SleepTime">2026-12-16T00:00:00Z</Data>
        <Data Name="WakeTime">2026-12-16T08:00:00Z</Data>
        <Data Name="WakeSourceType">6</Data>
        <Data Name="WakeTimerOwner">svchost.exe</Data>
        <Data Name="WakeTimerContext">UpdateOrchestrator</Data>
      </EventData>
    </Event>"#;
    match classify(&parse_event_xml(wake_v3).unwrap()).unwrap().0 {
        IncidentKind::Wake {
            wake_time,
            wake_source_type,
            wake_timer_owner,
            wake_timer_context,
            ..
        } => {
            assert_eq!(wake_time.as_deref(), Some("2026-12-16T08:00:00Z"));
            assert_eq!(wake_source_type.as_deref(), Some("Wake Timer"));
            assert_eq!(wake_timer_owner.as_deref(), Some("svchost.exe"));
            assert_eq!(wake_timer_context.as_deref(), Some("UpdateOrchestrator"));
        }
        other => panic!("{other:?}"),
    }

    // G6: `<Events>` wrapper with truncated middle record recovers BOTH first and last valid events.
    let wrapped_broken = r#"<Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><Provider Name="EventLog"/><EventID>6008</EventID><Level>2</Level><TimeCreated SystemTime="2026-12-16T01:00:00Z"/><Channel>System</Channel></System>
      </Event>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Broken
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><Provider Name="EventLog"/><EventID>6008</EventID><Level>2</Level><TimeCreated SystemTime="2026-12-16T02:00:00Z"/><Channel>System</Channel></System>
      </Event>
    </Events>"#;
    let res = parse_events_xml_multi(wrapped_broken);
    let ok = res.iter().filter(|r| r.is_ok()).count();
    let err = res.iter().filter(|r| r.is_err()).count();
    assert_eq!(ok, 2, "must recover both first and last event: {res:?}");
    assert_eq!(err, 1, "must report the broken middle event: {res:?}");
}
