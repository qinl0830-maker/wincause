//! Redaction regression tests.

use std::path::PathBuf;

use diag_core::redact::{Category, RedactionContext, Redactor};

fn sample() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/redact/sample_log.txt"),
    )
    .unwrap()
}

fn ctx() -> RedactionContext {
    RedactionContext::from_env([
        ("USERNAME", "jdoe"),
        ("COMPUTERNAME", "DESKTOP-7Q2M9XK"),
        ("USERDOMAIN", "CONTOSO"),
        ("USERPROFILE", r"C:\Users\jdoe"),
        (
            "OneDriveCommercial",
            r"C:\Users\jdoe\OneDrive - Contoso Ltd",
        ),
        ("GITHUB_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
        ("PATH", r"C:\Windows\System32"),
    ])
}

fn run() -> (String, Redactor) {
    let mut r = Redactor::new(ctx());
    let out = r.redact(&sample());
    (out, r)
}

#[test]
fn context_from_env() {
    let c = ctx();
    assert_eq!(c.usernames, vec!["jdoe"]);
    assert_eq!(c.hostnames, vec!["DESKTOP-7Q2M9XK"]);
    assert_eq!(c.domains, vec!["CONTOSO", "Contoso Ltd"]);
    assert_eq!(
        c.secret_values,
        vec!["ghp_abcdefghijklmnopqrstuvwxyz0123456789"]
    );
}

#[test]
fn removes_every_sensitive_value() {
    let (out, _) = run();
    for leaked in [
        "user jdoe",
        "Again jdoe",
        "JDOE",
        "DESKTOP-7Q2M9XK",
        "John.Doe@contoso.com",
        "Jane",
        "Contoso Ltd",
        "FILESRV01",
        "192.168.1.23",
        "192.168.1.1",
        "100.72.4.9",
        "203.0.113.77",
        "fe80::1c2b",
        "2001:db8:85a3",
        "3C-52-82-1A-2B-3C",
        "a4:83:e7:0f:11:22",
        "S-1-5-21-3623811015",
        "1A2B3C4D",
        "4C530001230517118221",
        "PF3A9XYZ",
        "ghp_abcdefghij",
        "eyJhbGciOiJIUzI1NiJ9",
        "smtp.corp.internal",
        "hp-4th-floor.local",
    ] {
        assert!(!out.contains(leaked), "leaked {leaked:?} in:\n{out}");
    }
    assert_eq!(
        out.matches("jdoe").count(),
        1,
        "only inside the unrelated word jdoework"
    );
}

#[test]
fn keeps_diagnostically_useful_text() {
    let (out, _) = run();
    for kept in [
        r"\\?\C:\Windows stays",
        "127.0.0.1",
        "10.0.22631.4602",
        "32.0.15.6094",
        "Version 1.2.3.4",
        "255.255.255.0",
        "::1 stays",
        "Time 02:13:44",
        "nt!KiPageFault+0x3a",
        "CDdb::Init",
        "S-1-5-18 stays",
        r"USB\VID_046D&PID_C52B\",
        "To be filled by O.E.M.",
        "jdoework",
        r"\AppData\Local\Temp\wincause.log",
    ] {
        assert!(out.contains(kept), "lost {kept:?} in:\n{out}");
    }
}

#[test]
fn placeholders_are_typed_and_consistent() {
    let (out, r) = run();
    assert!(out.contains(r"C:\Users\<USER_1>\AppData"));
    assert!(
        out.contains(r"C:\\Users\\<USER_1>\\Documents"),
        "JSON-escaped paths too:\n{out}"
    );
    assert!(out.contains("Again <USER_1> and <USER_1> but not jdoework"));
    assert!(out.contains(
        "LAN <IP4_PRIV_1>, gateway <IP4_PRIV_2>, CGNAT <IP4_PRIV_3>, public <IP4_PUB_1>"
    ));
    assert!(out.contains("<Computer><HOST_1></Computer>"));
    assert!(out.contains(r"\\<HOST_2>\public"));
    assert!(out.contains("<EMAIL_1>"));
    assert!(out.contains("%12") || out.contains("<IP6_1>"));
    assert!(out.contains("GITHUB_TOKEN=<SECRET_1>"));
    let audit = r.audit(r.residual_check(&[&out]));
    assert!(
        audit.residual_check_passed,
        "{:?}",
        audit.residual_categories
    );
    for cat in [
        "username",
        "hostname",
        "domain",
        "ipv4_private",
        "ipv4_public",
        "ipv6",
        "mac",
        "email",
        "serial",
        "device_id",
        "sid",
        "secret",
    ] {
        assert!(
            audit.by_category.contains_key(cat),
            "missing category {cat}: {:?}",
            audit.by_category
        );
    }
    let users: Vec<_> = audit
        .entries
        .iter()
        .filter(|e| e.category == Category::Username)
        .collect();
    assert_eq!(users.len(), 2, "jdoe and Jane: {users:?}");
}

#[test]
fn deterministic_output() {
    let (a, ra) = run();
    let (b, rb) = run();
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&ra.audit(vec![])).unwrap(),
        serde_json::to_string(&rb.audit(vec![])).unwrap()
    );
}

#[test]
fn audit_never_serializes_originals() {
    let (_, r) = run();
    let json = serde_json::to_string(&r.audit(vec![])).unwrap();
    assert!(!json.contains("jdoe"));
    assert!(!json.contains("192.168"));
    assert!(json.contains("<USER_1>"));
    // ...but the local preview does show them.
    assert!(r
        .preview()
        .iter()
        .any(|p| p.original == "jdoe" && p.placeholder == "<USER_1>"));
}

#[test]
fn residual_check_catches_leaks() {
    let (_, r) = run();
    let leaked = r.residual_check(&["oops jdoe was here and 8.8.4.4"]);
    assert!(leaked.contains(&"username".to_string()));
    assert!(leaked.contains(&"ipv4".to_string()));
}

#[test]
fn json_tree_redaction_keeps_keys() {
    let mut r = Redactor::new(ctx());
    let mut v =
        serde_json::json!({"computer": "DESKTOP-7Q2M9XK", "paths": [r"C:\Users\jdoe\x"], "n": 3});
    r.redact_json(&mut v);
    assert_eq!(v["computer"], "<HOST_1>");
    assert_eq!(v["paths"][0], r"C:\Users\<USER_1>\x");
    assert_eq!(v["n"], 3);
}

/// Regression: env values like `XDG_SESSION_CLASS=user` / `SESSIONNAME=Console`
/// must not become secret literals, and a secret literal must never rewrite the
/// inside of an existing placeholder (`<USER_1>` -> `<<SECRET_1>_1>`).
#[test]
fn ordinary_env_values_are_not_secrets_and_placeholders_survive() {
    let c = RedactionContext::from_env([
        ("USERNAME", "jdoe"),
        ("XDG_SESSION_CLASS", "user"),
        ("SESSIONNAME", "Console"),
        ("AUTHOR", "somebody"),
        ("API_KEY", "user"), // sensitive name but a trivially short value
    ]);
    assert!(c.secret_values.is_empty(), "{:?}", c.secret_values);

    let mut ctx = RedactionContext::from_env([("USERNAME", "jdoe")]);
    ctx.secret_values.push("USER".into()); // worst case: forced literal
    let mut r = Redactor::new(ctx);
    let out = r.redact(r"C:\Users\jdoe\game.log user Console");
    assert!(out.contains("<USER_1>"), "{out}");
    assert!(!out.contains("<<"), "placeholder was corrupted: {out}");
    assert!(out.contains("Console"));
}

/// Regression: a version under a *Version key is diagnostic data, not an IP.
#[test]
fn version_fields_are_kept_in_json() {
    let mut v = serde_json::json!({
        "data": {"AppVersion": "1.4.2.0", "ModuleVersion": "31.0.15.3742", "RemoteAddr": "8.8.4.4"},
        "text": "connected to 8.8.4.4"
    });
    let mut r = Redactor::new(RedactionContext::default());
    r.redact_json(&mut v);
    assert_eq!(v["data"]["AppVersion"], "1.4.2.0");
    assert_eq!(v["data"]["ModuleVersion"], "31.0.15.3742");
    assert_eq!(v["data"]["RemoteAddr"], "<IP4_PUB_1>");
    assert_eq!(v["text"], "connected to <IP4_PUB_1>");
}

#[test]
fn cjk_boundaries_url_creds_server_ip_ipv6_colon_and_json_unc() {
    let c = RedactionContext::from_env([("USERNAME", "张三"), ("COMPUTERNAME", "DESKTOP-7Q2M9XK")]);
    let mut r = Redactor::new(c);
    let input = concat!(
        "用户张三的电脑DESKTOP-7Q2M9XK崩溃，联系alice@example.com获取帮助，",
        "连接server 192.168.1.50超时，driver 10.0.0.5，网卡AA:BB:CC:DD:EE:FF断开，",
        "地址ip:2001:db8::1与fe80::1%Local_Area，",
        "代理https://alice:P!ssword99@intranet:8080/api，",
        "认证Authorization: Basic dXNlcjpwYXNzMTIz，",
        "共享\"\\\\\\\\FILESRV02\\\\share\"，",
        "目录C:\\Users\\John Doe\\OneDrive - Acme Corp\\logs，",
        "JSON {\"SerialNumber\": \"SN99887766\", \"api_key\": \"sk_live_9876543210\"}"
    );
    let out = r.redact(input);
    for leaked in [
        "张三",
        "DESKTOP-7Q2M9XK",
        "alice@example.com",
        "192.168.1.50",
        "10.0.0.5",
        "AA:BB:CC:DD:EE:FF",
        "2001:db8::1",
        "fe80::1%Local_Area",
        "alice:P!ssword99",
        "dXNlcjpwYXNzMTIz",
        "FILESRV02",
        "John Doe",
        "Acme Corp",
        "SN99887766",
        "sk_live_9876543210",
    ] {
        assert!(!out.contains(leaked), "leaked {leaked:?} in:\n{out}");
    }
    let residual = r.residual_check(&[&out]);
    assert!(
        residual.is_empty(),
        "unexpected residual: {residual:?} in:\n{out}"
    );

    // Residual check must also catch 2-char CJK ctx usernames and leftover MAC/SID/Bearer/URL creds.
    let leak_probe = r.residual_check(&[
        "用户张三仍在，网卡11:22:33:44:55:66，SID S-1-5-21-1-2-3-1001，https://u:p@h/x，Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijkl",
    ]);
    for cat in ["username", "mac", "sid", "secret"] {
        assert!(
            leak_probe.contains(&cat.to_string()),
            "residual_check missed {cat}: {leak_probe:?}"
        );
    }
}

#[test]
fn spaced_username_at_end_of_path_with_known_ctx() {
    let c = RedactionContext::from_env([("USERNAME", "John Doe")]);
    let mut r = Redactor::new(c);
    let out = r.redact(r"Profile dir is C:\Users\John Doe");
    assert!(!out.contains("John"), "{out}");
    assert!(!out.contains("Doe"), "{out}");
    assert!(out.contains(r"C:\Users\<USER_1>"), "{out}");
}

#[test]
fn round2_s2_s3_s4_credentials_profiles_unc_sid_ipv6_serial_and_devid() {
    // S3: Known short username prefix must NOT truncate longer profile directory names.
    let c_li = RedactionContext::from_env([("USERNAME", "Li")]);
    let mut r_li = Redactor::new(c_li);
    let p_li = r_li.redact(r#"Path C:\Users\Li Ming\docs and quoted "C:\Users\Zhao Ming""#);
    assert!(!p_li.contains("Ming"), "truncated spaced username: {p_li}");
    assert!(!p_li.contains("Zhao"), "leaked quoted username: {p_li}");
    assert!(r_li.residual_check(&[&p_li]).is_empty());

    let c_cn = RedactionContext::from_env([("USERNAME", "小明")]);
    let mut r_cn = Redactor::new(c_cn);
    let p_cn = r_cn.redact(r"C:\Users\小明王\x");
    assert!(!p_cn.contains("王"), "truncated CJK username: {p_cn}");
    assert!(r_cn.residual_check(&[&p_cn]).is_empty());

    // S3: Extended UNC path redacts host AND custom share/folder names.
    let mut r_unc = Redactor::new(RedactionContext::default());
    let p_unc = r_unc.redact(r"\\?\UNC\fileserver\共享\项目");
    for leak in ["fileserver", "共享", "项目"] {
        assert!(!p_unc.contains(leak), "leaked {leak} in {p_unc}");
    }
    assert!(r_unc.residual_check(&[&p_unc]).is_empty());

    // S2: Empty-user URLs, token-only URLs, short Bearer, Digest multi-param,
    // IP-inside-password, escaped JSON quotes, XML secrets, bare tokens, short sensitive env.
    let c_sec = RedactionContext::from_env([("DB_PASSWORD", "abc123")]);
    assert!(
        c_sec.secret_values.iter().any(|v| v == "abc123"),
        "short sensitive env value should be tracked: {:?}",
        c_sec.secret_values
    );
    let mut r_sec = Redactor::new(c_sec);
    let sec_in = concat!(
        "redis://:CanaryOnly@cache:6379\n",
        "https://tokenonly@host:123\n",
        "Authorization: Bearer abc123\n",
        "Authorization: Digest username=\"Synthetic\", response=\"FAKE-RESPONSE\"\n",
        "password=\"prefix-10.23.45.67-suffix\"\n",
        "{\"password\":\"demo\\\"value\"}\n",
        "<Password>NOT_A_SECRET</Password>\n",
        "bare ghp_1234567890abcdef and sk-proj-abcdef1234567890\n",
        "standalone abc123 leaked\n",
    );
    let sec_out = r_sec.redact(sec_in);
    for leak in [
        "CanaryOnly",
        "tokenonly",
        "abc123",
        "Synthetic",
        "FAKE-RESPONSE",
        "prefix",
        "10.23.45.67",
        "suffix",
        "demo",
        "value",
        "NOT_A_SECRET",
        "ghp_1234567890abcdef",
        "sk-proj-abcdef1234567890",
    ] {
        assert!(!sec_out.contains(leak), "S2 leaked {leak:?} in:\n{sec_out}");
    }
    let res = r_sec.residual_check(&[&sec_out]);
    assert!(
        res.is_empty(),
        "S2 unexpected residual {res:?} in:\n{sec_out}"
    );

    // S2: Self-check must independently catch partial placeholder overlap and bare tokens.
    let leak_res = r_sec.residual_check(&[
        "password=\"prefix-<IP4_PRIV_1>-suffix\" bare sk-proj-abcdef1234567890 <Password>RAW</Password>",
    ]);
    assert!(
        leak_res.contains(&"secret".to_string()),
        "residual check failed to catch secret leak: {leak_res:?}"
    );

    // S4: All-alpha DeviceInstanceID, Entra SID (S-1-12-1), single-group IPv6 + bracketed IPv6,
    // XML SerialNumber, spaced Serial Number.
    let mut r_id = Redactor::new(RedactionContext::default());
    let id_in = concat!(
        "USB\\VID_1234&PID_5678\\TESTSERIAL ",
        "S-1-12-1-111-222-333-444 ",
        "fd00:: fe80::%12 [2001:db8::1]:443 ::ffff:192.168.1.1 [fe80::a%12]:80 ",
        "<SerialNumber>FAKE000123</SerialNumber> ",
        "Serial Number: TEST 123456",
    );
    let id_out = r_id.redact(id_in);
    for leak in [
        "TESTSERIAL",
        "S-1-12-1-111-222-333-444",
        "fd00::",
        "fe80::%12",
        "2001:db8::1",
        "192.168.1.1",
        "fe80::a%12",
        "FAKE000123",
        "TEST",
        "123456",
    ] {
        assert!(!id_out.contains(leak), "S4 leaked {leak:?} in:\n{id_out}");
    }
    assert!(
        r_id.residual_check(&[&id_out]).is_empty(),
        "S4 unexpected residual in:\n{id_out}"
    );
    // Independent residual scan catches S4 leftovers.
    let id_res = r_id.residual_check(&[id_in]);
    for cat in ["device_id", "sid", "ipv6", "serial"] {
        assert!(
            id_res.contains(&cat.to_string()),
            "S4 residual missed {cat}: {id_res:?}"
        );
    }
}
