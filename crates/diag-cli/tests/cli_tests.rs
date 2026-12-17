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
fn fix_apply_refuses_piped_stdin_and_offline_apply() {
    let fx = fixtures();
    let mut child = Command::new(bin())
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
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let _ = child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"disable-wake-hid-keyboard-device\n");
    }
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success(), "offline/piped fix --apply must fail");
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
