//! Kernel minidump parser tests (synthetic PAGEDU64 samples).

use std::path::PathBuf;

use diag_core::dump::culprit::CandidateSource;
use diag_core::dump::layout as L;
use diag_core::dump::synth::{SynthDriver, SynthDump};
use diag_core::dump::{
    analyze_dump_bytes, bugcheck, filetime_to_utc, parse_kernel_dump, utc_to_filetime, DumpError,
};
use diag_core::Confidence;

const K: u64 = 0xFFFF_F800_0000_0000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dumps")
        .join(name)
}

fn tdr_dump() -> SynthDump {
    SynthDump {
        bugcheck_code: 0x116,
        params: [
            0xffffc30b4c5f2010,
            0xfffff80008123456,
            0xffffffffc000009a,
            0x4,
        ],
        context_rip: K + 0x0020_0000 + 0x41_0000, // inside ntoskrnl (KeBugCheckEx)
        ..Default::default()
    }
    .with_typical_drivers()
}

/// The committed binary samples must match what the builder produces, so the
/// fixtures and the code cannot silently drift apart. Set
/// `WINCAUSE_REGEN_FIXTURES=1` to rewrite them.
fn committed_samples() -> Vec<(&'static str, Vec<u8>)> {
    let valid = tdr_dump().build();
    let mut truncated = valid.clone();
    truncated.truncate(0x2030);
    let mut bad_list = valid.clone();
    // Point DriverListOffset far beyond the end of the file.
    bad_list[L::TRIAGE_HEADER_OFFSET + L::T_DRIVER_LIST_OFFSET..][..4]
        .copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
    let mut bad_sig = valid.clone();
    bad_sig[4..8].copy_from_slice(b"XXXX");
    vec![
        ("valid_triage_0x116.dmp", valid),
        ("corrupt_truncated.dmp", truncated),
        ("corrupt_bad_driverlist.dmp", bad_list),
        ("corrupt_bad_signature.dmp", bad_sig),
    ]
}

#[test]
fn committed_binary_samples_are_current() {
    let regen = std::env::var("WINCAUSE_REGEN_FIXTURES").is_ok();
    for (name, bytes) in committed_samples() {
        let p = fixture(name);
        if regen {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &bytes).unwrap();
        }
        let on_disk = std::fs::read(&p).unwrap_or_else(|_| {
            panic!("missing fixture {name}; run with WINCAUSE_REGEN_FIXTURES=1")
        });
        assert_eq!(on_disk, bytes, "fixture {name} is stale");
    }
}

#[test]
fn parses_valid_triage_header_and_drivers() {
    let bytes = std::fs::read(fixture("valid_triage_0x116.dmp")).unwrap();
    assert_eq!(
        bytes.len(),
        0x40000,
        "256 KiB like a real small memory dump"
    );
    let d = parse_kernel_dump(&bytes).unwrap();
    let h = &d.header;
    assert_eq!(h.build_number, 22631);
    assert_eq!(h.major_version, 0xF);
    assert_eq!(h.machine, "x64");
    assert_eq!(h.processors, 8);
    assert_eq!(h.bugcheck_code, 0x116);
    assert_eq!(h.bugcheck_name.as_deref(), Some("VIDEO_TDR_FAILURE"));
    assert_eq!(h.bugcheck_params[1].0, 0xfffff80008123456);
    assert_eq!(h.dump_type, L::DUMP_TYPE_TRIAGE);
    assert_eq!(
        h.crash_time.unwrap().to_rfc3339(),
        "2026-12-15T02:13:40+00:00"
    );
    assert_eq!(h.system_uptime_secs, Some(3600));

    let t = d.triage.as_ref().unwrap();
    assert!(t.valid_signature.is_some());
    assert_eq!(t.driver_entry_stride, Some(0xA8));
    assert_eq!(d.drivers.len(), 5);
    let nv = d.drivers.iter().find(|x| x.name == "nvlddmkm.sys").unwrap();
    assert_eq!(nv.base.0, K + 0x0800_0000);
    assert_eq!(nv.size, 0x0300_0000);
    assert!(!nv.microsoft_core);
    assert_eq!(nv.timestamp, Some(1_765_000_000));
    assert!(nv.timestamp_utc.is_some());
    // Reproducible-build hash timestamps are kept raw but not shown as dates.
    let nt = d.drivers.iter().find(|x| x.name == "ntoskrnl.exe").unwrap();
    assert!(nt.microsoft_core);
    assert_eq!(nt.timestamp, Some(0x9B5E_3C11));
    assert!(nt.timestamp_utc.is_none());
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
}

#[test]
fn tdr_param2_blames_vendor_driver_not_dxgkrnl_or_ntoskrnl() {
    let a = analyze_dump_bytes("x.dmp", &tdr_dump().build(), &[]).unwrap();
    let top = a.top_candidate().unwrap();
    assert_eq!(top.module, "nvlddmkm.sys");
    assert_eq!(
        top.confidence,
        Confidence::Medium,
        "offline is capped at medium"
    );
    assert!(top
        .sources
        .contains(&CandidateSource::BugcheckParameter { index: 2 }));
    // ntoskrnl shows up only through the context RIP and is flagged as core.
    let nt = a
        .candidates
        .iter()
        .find(|c| c.module == "ntoskrnl.exe")
        .unwrap_or_else(|| panic!("{:#?}", a.candidates));
    assert!(nt.microsoft_core);
    assert_eq!(nt.confidence, Confidence::Low);
    assert!(a.candidates[0].module == "nvlddmkm.sys");
    assert!(a.notes[0].en.contains("NOT a symbol-resolved call stack"));
}

#[test]
fn recent_driver_change_boosts_candidate() {
    let mut d = tdr_dump();
    d.params = [0, 0, 0, 0];
    d.stack = vec![K + 0x0C00_0100, K + 0x0C00_0200]; // rtwlane.sys on the stack
    let plain = analyze_dump_bytes("x.dmp", &d.build(), &[]).unwrap();
    let boosted = analyze_dump_bytes("x.dmp", &d.build(), &["rtwlane.sys".into()]).unwrap();
    let p = plain
        .candidates
        .iter()
        .find(|c| c.module == "rtwlane.sys")
        .unwrap();
    let b = boosted
        .candidates
        .iter()
        .find(|c| c.module == "rtwlane.sys")
        .unwrap();
    assert!(!p.recently_changed && b.recently_changed);
    assert!(b.score > p.score);
    // I3: pure raw stack scans keep Low confidence even when recently changed.
    assert_eq!(b.confidence, Confidence::Low);
    assert!(matches!(
        p.sources[0],
        CandidateSource::StackScan { hits: 2 }
    ));
}

#[test]
fn only_core_modules_produces_warning_note_and_no_top_candidate() {
    let d = SynthDump {
        bugcheck_code: 0x3B,
        params: [0xc0000005, K + 0x0020_1000, 0, 0], // inside ntoskrnl
        ..Default::default()
    }
    .with_typical_drivers();
    let a = analyze_dump_bytes("x.dmp", &d.build(), &[]).unwrap();
    assert!(a.top_candidate().is_none());
    assert!(a.candidates.iter().all(|c| c.microsoft_core));
    assert!(a
        .notes
        .iter()
        .any(|n| n.en.contains("does NOT mean Windows itself is at fault")));
}

#[test]
fn unloaded_driver_range_is_reported() {
    let mut d = SynthDump {
        bugcheck_code: 0xD1,
        ..Default::default()
    }
    .with_typical_drivers();
    let start = K + 0x2000_0000;
    d.unloaded = vec![
        ("oldvpnfilter.sys".into(), start, start + 0x4_0000),
        ("tiny.sys".into(), start + 0x10_0000, start + 0x11_0000),
    ];
    d.params = [0x10, 2, 0, start + 0x1234];
    let a = analyze_dump_bytes("x.dmp", &d.build(), &[]).unwrap();
    assert_eq!(a.dump.unloaded.len(), 2);
    assert_eq!(
        a.dump.unloaded[0].name,
        "oldvpnfilte"[..].to_string() + "r",
        "12-char inline name"
    );
    assert!(a.dump.unloaded[0].name_truncated);
    let top = a.top_candidate().unwrap();
    assert!(matches!(
        top.sources[0],
        CandidateSource::UnloadedDriverRange { index: 4 }
    ));
}

#[test]
fn rejects_non_kernel_dumps_cleanly() {
    assert_eq!(parse_kernel_dump(&[]).unwrap_err(), DumpError::TooSmall(0));
    assert_eq!(
        parse_kernel_dump(b"MDMP\x93\xa7\x00\x00").unwrap_err(),
        DumpError::UserModeMinidump
    );
    let mut p32 = vec![0u8; 0x1000];
    p32[0..8].copy_from_slice(b"PAGEDUMP");
    assert_eq!(
        parse_kernel_dump(&p32).unwrap_err(),
        DumpError::Dump32Unsupported
    );
    let bad = std::fs::read(fixture("corrupt_bad_signature.dmp")).unwrap();
    assert_eq!(
        parse_kernel_dump(&bad).unwrap_err(),
        DumpError::BadSignature
    );
    let mut short = tdr_dump().build();
    short.truncate(0x100);
    assert!(matches!(
        parse_kernel_dump(&short),
        Err(DumpError::TooSmall(0x100))
    ));
}

#[test]
fn truncated_after_header_degrades_gracefully() {
    let bytes = std::fs::read(fixture("corrupt_truncated.dmp")).unwrap();
    let d = parse_kernel_dump(&bytes).unwrap();
    assert_eq!(d.header.bugcheck_code, 0x116);
    assert!(d.drivers.is_empty());
    assert!(
        d.warnings
            .iter()
            .any(|w| w.contains("triage") || w.contains("driver")),
        "{:?}",
        d.warnings
    );
}

#[test]
fn bad_driver_list_offset_keeps_header() {
    let bytes = std::fs::read(fixture("corrupt_bad_driverlist.dmp")).unwrap();
    let a = analyze_dump_bytes("bad.dmp", &bytes, &[]).unwrap();
    assert_eq!(a.dump.header.bugcheck_code, 0x116);
    assert!(a.dump.drivers.is_empty());
    assert!(
        a.dump.warnings.iter().any(|w| w.contains("driver list")),
        "{:?}",
        a.dump.warnings
    );
}

#[test]
fn missing_triage_signature_fails_closed_to_header_only() {
    let d = SynthDump {
        write_valid_signature: false,
        ..Default::default()
    }
    .with_typical_drivers();
    let a = analyze_dump_bytes("nosig.dmp", &d.build(), &[]).unwrap();
    assert!(a.dump.triage.as_ref().unwrap().valid_signature.is_none());
    assert!(a
        .dump
        .warnings
        .iter()
        .any(|w| w.contains("validity signature")));
    assert!(
        a.dump.drivers.is_empty(),
        "I2: invalid triage signature must not emit drivers"
    );
    assert!(
        a.candidates.is_empty(),
        "I2: invalid triage signature must not produce candidates"
    );
}

#[test]
fn round2_i2_i3_g4_arm64_pool_bounds_dedup_stack_exact_stem_and_truncation_bytes() {
    // I2: ARM64 dump skips x64 triage parsing and emits zero module candidates.
    let mut arm = tdr_dump().build();
    arm[L::OFF_MACHINE_IMAGE_TYPE..L::OFF_MACHINE_IMAGE_TYPE + 4]
        .copy_from_slice(&L::MACHINE_ARM64.to_le_bytes());
    let a_arm = analyze_dump_bytes("arm64.dmp", &arm, &[]).unwrap();
    assert_eq!(a_arm.dump.header.machine, "arm64");
    assert!(a_arm.dump.drivers.is_empty());
    assert!(a_arm.candidates.is_empty());

    // I2: Shrinking StringPoolSize past the last driver's UTF-16 payload rejects the driver table.
    let mut bad_pool = tdr_dump().build();
    bad_pool[L::TRIAGE_HEADER_OFFSET + L::T_STRING_POOL_SIZE..][..4]
        .copy_from_slice(&12u32.to_le_bytes());
    let a_pool = analyze_dump_bytes("badpool.dmp", &bad_pool, &[]).unwrap();
    assert!(a_pool.dump.drivers.is_empty());
    assert!(a_pool.candidates.is_empty());

    // I3: Substring driver name `audio.sys` must NOT boost `audiofilter.sys`, duplicate
    // stack addresses deduplicate to 1 hit, and pure stack scan never becomes top_candidate.
    let mut d = SynthDump {
        bugcheck_code: 0x133,
        params: [1, 0, 0, 0],
        ..Default::default()
    };
    d.drivers = vec![
        SynthDriver {
            name: "kbdhid.sys".into(),
            base: K + 0x0100_0000,
            size: 0x0010_0000,
            timestamp: 1_765_000_000,
        },
        SynthDriver {
            name: "mouhid.sys".into(),
            base: K + 0x0200_0000,
            size: 0x0010_0000,
            timestamp: 1_765_000_000,
        },
        SynthDriver {
            name: "audiofilter.sys".into(),
            base: K + 0x0500_0000,
            size: 0x0010_0000,
            timestamp: 1_765_000_000,
        },
    ];
    d.stack = vec![K + 0x0500_0100, K + 0x0500_0100]; // identical duplicate pointer
    let a_st = analyze_dump_bytes("stack.dmp", &d.build(), &["audio.sys".into()]).unwrap();
    assert!(a_st.dump.drivers[0].microsoft_core, "kbdhid.sys is MS core");
    assert!(a_st.dump.drivers[1].microsoft_core, "mouhid.sys is MS core");
    let af = a_st
        .candidates
        .iter()
        .find(|c| c.module == "audiofilter.sys")
        .unwrap();
    assert!(
        !af.recently_changed,
        "substring audio.sys must not match audiofilter.sys"
    );
    assert_eq!(af.confidence, Confidence::Low);
    assert!(matches!(
        af.sources[0],
        CandidateSource::StackScan { hits: 1 }
    ));
    assert!(
        a_st.top_candidate().is_none(),
        "pure StackScanHeuristic must never become top_candidate"
    );

    // G4: 32 MiB + 1 byte truncation warning prints exact byte counts instead of "32 MiB of 32 MiB".
    let bytes = tdr_dump().build();
    let total = 32 * 1024 * 1024 + 1;
    let a_tr =
        diag_core::dump::analyze_dump_bytes_with_size("big.dmp", &bytes, total, true, &[]).unwrap();
    assert!(
        a_tr.dump
            .warnings
            .iter()
            .any(|w| w.contains(&total.to_string()) && w.contains(&bytes.len().to_string())),
        "{:?}",
        a_tr.dump.warnings
    );
}

#[test]
fn non_triage_dump_reads_header_only() {
    let d = SynthDump {
        dump_type: L::DUMP_TYPE_KERNEL_MEMORY,
        ..Default::default()
    }
    .with_typical_drivers();
    let k = parse_kernel_dump(&d.build()).unwrap();
    assert!(k.triage.is_none());
    assert_eq!(k.header.dump_type_name, "kernel memory (bitmap)");
    assert!(k
        .warnings
        .iter()
        .any(|w| w.contains("header only") || w.contains("only the header")));
}

#[test]
fn alternative_stride_is_self_validated_without_timestamps() {
    let d = SynthDump {
        driver_stride: 0xB0,
        ..Default::default()
    }
    .with_typical_drivers();
    let k = parse_kernel_dump(&d.build()).unwrap();
    assert_eq!(k.triage.as_ref().unwrap().driver_entry_stride, Some(0xB0));
    assert_eq!(k.drivers.len(), 5);
    assert!(k.drivers.iter().all(|x| x.timestamp.is_none()));
    assert!(k.warnings.iter().any(|w| w.contains("stride")));
}

#[test]
fn mutation_fuzz_never_panics() {
    let base = tdr_dump().build();
    let mut seed: u64 = 0x5EED_1234_ABCD_0001;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..400 {
        let mut b = base.clone();
        let flips = (next() % 64) as usize + 1;
        for _ in 0..flips {
            // Bias mutations towards the header and triage regions.
            let region = if next() % 2 == 0 { 0x2100 } else { 0x6000 };
            let pos = (next() as usize) % region;
            b[pos] = next() as u8;
        }
        if next() % 5 == 0 {
            let cut = (next() as usize) % b.len();
            b.truncate(cut);
        }
        let _ = analyze_dump_bytes("fuzz.dmp", &b, &["x.sys".into()]);
    }
}

#[test]
fn filetime_roundtrip_and_bugcheck_names() {
    let t = chrono::DateTime::from_timestamp(1_797_300_820, 1_234_500).unwrap();
    assert_eq!(filetime_to_utc(utc_to_filetime(t)).unwrap(), t);
    assert!(filetime_to_utc(0).is_none());
    assert_eq!(bugcheck::normalize(0x1000007E), 0x7E);
    assert_eq!(
        bugcheck::name(0x1000007E),
        Some("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED")
    );
    assert_eq!(
        bugcheck::label(0x9F),
        "0x0000009F (DRIVER_POWER_STATE_FAILURE)"
    );
    assert_eq!(bugcheck::label(0x12345), "0x00012345");
}

#[test]
fn custom_driver_set_roundtrip() {
    let d = SynthDump {
        drivers: (0..60)
            .map(|i| SynthDriver {
                name: format!("drv{i:02}.sys"),
                base: K + 0x1000_0000 + i * 0x10_0000,
                size: 0x8_0000,
                timestamp: 1_700_000_000 + i as u32,
            })
            .collect(),
        ..Default::default()
    };
    let k = parse_kernel_dump(&d.build()).unwrap();
    assert_eq!(k.drivers.len(), 60);
    assert_eq!(k.drivers[59].name, "drv59.sys");
}

#[test]
fn bugcheck_141_maps_param2_and_short_driver_names_do_not_false_boost() {
    let mut d = SynthDump {
        bugcheck_code: 0x141,
        params: [0, K + 0x0812_3456, 0, 0],
        ..Default::default()
    }
    .with_typical_drivers();
    let a = analyze_dump_bytes("live141.dmp", &d.build(), &[]).unwrap();
    assert_eq!(a.top_candidate().unwrap().module, "nvlddmkm.sys");

    // Short changed driver name "io.sys" must NOT boost unrelated "audiofilter.sys",
    // and a lone 1-hit stack scan must not become top_candidate.
    d.bugcheck_code = 0x139;
    d.params = [0; 4];
    d.drivers.push(SynthDriver {
        name: "audiofilter.sys".into(),
        base: K + 0x1400_0000,
        size: 0x10_0000,
        timestamp: 1_700_000_000,
    });
    d.stack = vec![K + 0x1400_0100];
    let a = analyze_dump_bytes("stack1.dmp", &d.build(), &["io.sys".into()]).unwrap();
    let af = a
        .candidates
        .iter()
        .find(|c| c.module == "audiofilter.sys")
        .unwrap();
    assert!(!af.recently_changed, "io must not match audiofilter");
    assert!(
        a.top_candidate().is_none(),
        "single raw stack hit should not be promoted to top_candidate"
    );
}

#[test]
fn core_list_covers_modern_windows_drivers() {
    for core in [
        "pdc.sys",
        "cldflt.sys",
        "wdiwifi.sys",
        "bthport.sys",
        "usbaudio2.sys",
    ] {
        assert!(
            diag_core::dump::culprit::is_microsoft_core(core),
            "{core} should be marked microsoft_core"
        );
    }
}
