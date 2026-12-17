//! End-to-end CLI integration tests for the `wincause` binary.

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wincause"))
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("diag-core")
        .join("tests")
        .join("fixtures")
}

#[test]
fn scan_and_export_ai_preserve_dotted_out_paths() {
    let fx = fixtures();
    let scan = Command::new(bin())
        .args([
            "--lang",
            "en",
            "scan",
            "--events-xml",
            fx.join("events/scenario_wevtutil.xml").to_str().unwrap(),
            "--dump",
            fx.join("dumps/valid_triage_0x116.dmp").to_str().unwrap(),
            "--now",
            "2026-12-17T12:00:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(stdout.contains("VIDEO_TDR_FAILURE"), "{stdout}");

    let out_dir = std::env::temp_dir().join(format!("wincause-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&out_dir).unwrap();
    // Dotted base name must NOT strip `.17` when appending `.md`/`.json`.
    let base = out_dir.join("report-2026.12.17");
    let exp = Command::new(bin())
        .args([
            "--lang",
            "en",
            "export-ai",
            "--events-xml",
            fx.join("events/scenario_wevtutil.xml").to_str().unwrap(),
            "--now",
            "2026-12-17T12:00:00Z",
            "--out",
            base.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let md_path = out_dir.join("report-2026.12.17.md");
    let json_path = out_dir.join("report-2026.12.17.json");
    assert!(md_path.is_file(), "missing {}", md_path.display());
    assert!(json_path.is_file(), "missing {}", json_path.display());
    let md = std::fs::read_to_string(&md_path).unwrap();
    assert!(md.contains("residual self-check: passed"), "{md}");
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn fix_apply_separately_rejects_offline_plan_and_non_tty_preview_and_days_zero() {
    let fx = fixtures();
    // G5 (case 1): Offline plan rejection checked explicitly by error reason.
    let off = Command::new(bin())
        .args([
            "--lang",
            "en",
            "fix",
            "--wake-armed",
            fx.join("powercfg/wake_armed.txt").to_str().unwrap(),
            "--apply",
            "disable-wake-hid-keyboard-device",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!off.status.success());
    let off_err = String::from_utf8_lossy(&off.stderr);
    assert!(
        off_err.contains("offline inputs can only be listed"),
        "expected offline rejection, got: {off_err}"
    );

    // S5: `export-ai --preview` refuses redirected stdout/stdin BEFORE printing any originals.
    let prev = Command::new(bin())
        .args([
            "--lang",
            "en",
            "export-ai",
            "--events-xml",
            fx.join("events/scenario_wevtutil.xml").to_str().unwrap(),
            "--now",
            "2026-12-17T12:00:00Z",
            "--preview",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !prev.status.success(),
        "--preview must fail on redirected stdout/stdin"
    );
    assert!(
        prev.stdout.is_empty(),
        "S5: redirected --preview must NOT emit any preview output before aborting: {}",
        String::from_utf8_lossy(&prev.stdout)
    );

    // S12: `wake --json` with pure Power-Troubleshooter event input must NOT output `null`.
    let wake_only = Command::new(bin())
        .args([
            "--lang",
            "en",
            "wake",
            "--events-xml",
            fx.join("events/power_troubleshooter_1.xml")
                .to_str()
                .unwrap(),
            "--now",
            "2026-12-17T12:00:00Z",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        wake_only.status.success(),
        "{}",
        String::from_utf8_lossy(&wake_only.stderr)
    );
    let wj = String::from_utf8_lossy(&wake_only.stdout);
    assert!(
        wj.trim() != "null" && wj.contains("USB Composite"),
        "S12: wake --json returned: {wj}"
    );

    // S9: `bsod --symbol-path srv*...` without `--symbols` must fail closed.
    let bad_sym = Command::new(bin())
        .args([
            "--lang",
            "en",
            "bsod",
            "--no-live",
            "--symbol-path",
            "srv*C:\\cache*https://msdl.microsoft.com/download/symbols",
            fx.join("dumps/valid_triage_0x116.dmp").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_sym.status.success());
    let sym_err = String::from_utf8_lossy(&bad_sym.stderr);
    assert!(sym_err.contains("without explicit --symbols"), "{sym_err}");

    // G7: `--days 0` is rejected by CLI argument validation.
    let bad_days = Command::new(bin())
        .args(["scan", "--days", "0", "--no-live"])
        .output()
        .unwrap();
    assert!(!bad_days.status.success());

    // I16: `Format::Both` atomic export fails without writing `.md` when `.json` target is a directory.
    let tmp = std::env::temp_dir().join(format!("wincause-atomic-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("rep.json")).unwrap();
    let atom = Command::new(bin())
        .args([
            "--lang",
            "en",
            "export-ai",
            "--events-xml",
            fx.join("events/scenario_wevtutil.xml").to_str().unwrap(),
            "--now",
            "2026-12-17T12:00:00Z",
            "--format",
            "both",
            "--out",
            tmp.join("rep").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!atom.status.success());
    assert!(
        !tmp.join("rep.md").exists(),
        "I16: rep.md must NOT be written when rep.json is a directory"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rules_list_and_bsod_offline_work() {
    let fx = fixtures();
    let rules = Command::new(bin())
        .args(["rules", "--list"])
        .output()
        .unwrap();
    assert!(rules.status.success());
    let list = String::from_utf8_lossy(&rules.stdout);
    assert!(list.contains("kp41-no-bugcheck"));
    assert!(list.contains("kp41-during-modern-standby"));
    assert!(list.contains("bsod-driver-memory-protection"));

    let bsod = Command::new(bin())
        .args([
            "--lang",
            "zh",
            "bsod",
            "--no-live",
            fx.join("dumps/valid_triage_0x116.dmp").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        bsod.status.success(),
        "{}",
        String::from_utf8_lossy(&bsod.stderr)
    );
    let out = String::from_utf8_lossy(&bsod.stdout);
    assert!(out.contains("nvlddmkm.sys"), "{out}");
    assert!(out.contains("离线快检"), "{out}");
}
