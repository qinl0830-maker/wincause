//! Deterministic privacy redaction with an audit trail.
//!
//! * **Deterministic** – placeholders are numbered by first appearance
//!   (`<USER_1>`, `<IP4_PRIV_2>` …) and passes run in a fixed order, so the same
//!   input always produces byte-identical output. No hashing: a hash of a user
//!   name could be reversed with a dictionary.
//! * **Previewable** – originals are kept in memory only, for the local preview
//!   table; they are never serialized (`#[serde(skip)]`).
//! * **Auditable** – every export carries counts per category, the list of
//!   placeholders, and the result of a residual self-check that re-scans the
//!   output for every original value and for leftover IPs/MACs/e-mails.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Bumped whenever the set or order of passes changes.
pub const ENGINE_VERSION: &str = "redact-3";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Username,
    Hostname,
    Domain,
    Ipv4Private,
    Ipv4Public,
    Ipv6,
    Mac,
    Email,
    Serial,
    DeviceId,
    Sid,
    Secret,
}

impl Category {
    pub fn prefix(self) -> &'static str {
        match self {
            Category::Username => "USER",
            Category::Hostname => "HOST",
            Category::Domain => "DOMAIN",
            Category::Ipv4Private => "IP4_PRIV",
            Category::Ipv4Public => "IP4_PUB",
            Category::Ipv6 => "IP6",
            Category::Mac => "MAC",
            Category::Email => "EMAIL",
            Category::Serial => "SERIAL",
            Category::DeviceId => "DEVID",
            Category::Sid => "SID",
            Category::Secret => "SECRET",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Category::Username => "username",
            Category::Hostname => "hostname",
            Category::Domain => "domain",
            Category::Ipv4Private => "ipv4_private",
            Category::Ipv4Public => "ipv4_public",
            Category::Ipv6 => "ipv6",
            Category::Mac => "mac",
            Category::Email => "email",
            Category::Serial => "serial",
            Category::DeviceId => "device_id",
            Category::Sid => "sid",
            Category::Secret => "secret",
        }
    }
}

/// Values known in advance (from the live system) that must be removed wherever they appear.
#[derive(Debug, Clone, Default)]
pub struct RedactionContext {
    pub usernames: Vec<String>,
    pub hostnames: Vec<String>,
    pub domains: Vec<String>,
    pub serials: Vec<String>,
    pub secret_values: Vec<String>,
}

/// Environment variable names whose values are treated as secrets. Deliberately
/// specific: a bare `SESSION` would catch `SESSIONNAME=Console` on Windows and
/// then redact the word "Console" everywhere.
static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|(^|_)PWD$|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH_?(TOKEN|KEY|SECRET)|AUTHORIZATION|SESSION_?(ID|KEY|TOKEN)|COOKIE|CONNECTION_?STRING)").unwrap()
});

static VERSION_ONLY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\d{1,5}(\.\d{1,5}){1,3}\s*$").unwrap());

pub fn is_version_only(s: &str) -> bool {
    VERSION_ONLY.is_match(s)
}

/// A placeholder written by the redactor, e.g. `<USER_1>` or `<IP4_PRIV_2>`.
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[A-Z][A-Z0-9_]*_\d+>").unwrap());

const ENV_SECRET_STOPWORDS: &[&str] = &[
    "user", "console", "true", "false", "null", "none", "default", "unknown", "local", "system",
    "yes", "no", "on", "off",
];

/// For explicitly sensitive environment variable names (`DB_PASSWORD`, `API_KEY`, etc.),
/// keep even short non-trivial values (e.g. `abc123`) while excluding tiny or common
/// sentinel words (`user`, `true`, `none`) that would shred ordinary report prose.
fn plausible_secret(v: &str) -> bool {
    let n = v.chars().count();
    if n < 4 {
        return false;
    }
    !ENV_SECRET_STOPWORDS.contains(&v.to_ascii_lowercase().as_str())
}

fn is_sole_placeholder(s: &str) -> bool {
    let t = s.trim();
    PLACEHOLDER
        .find(t)
        .map(|m| m.start() == 0 && m.end() == t.len())
        .unwrap_or(false)
}

fn is_bare_auth_scheme(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "bearer"
            | "basic"
            | "digest"
            | "token"
            | "apikey"
            | "oauth"
            | "ntlm"
            | "negotiate"
            | "aws4-hmac-sha256"
    )
}

fn is_redacted_secret_value(s: &str) -> bool {
    if is_sole_placeholder(s) {
        return true;
    }
    let mut parts = s.split_whitespace();
    if let (Some(scheme), Some(rest), None) = (parts.next(), parts.next(), parts.next()) {
        if is_bare_auth_scheme(scheme) && is_sole_placeholder(rest) {
            return true;
        }
    }
    false
}

impl RedactionContext {
    /// Build from environment variables (`USERNAME`, `COMPUTERNAME`, `USERDOMAIN`,
    /// `USERDNSDOMAIN`, `LOGONSERVER`, `USERPROFILE`, `OneDriveCommercial`, and any
    /// variable whose name looks sensitive).
    pub fn from_env<I, K, V>(vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut ctx = RedactionContext::default();
        let vars: Vec<(String, String)> = vars
            .into_iter()
            .map(|(k, v)| (k.as_ref().to_string(), v.as_ref().to_string()))
            .collect();
        let get = |name: &str| {
            vars.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let computer = get("COMPUTERNAME");
        if let Some(u) = get("USERNAME") {
            ctx.usernames.push(u);
        }
        if let Some(p) = get("USERPROFILE") {
            if let Some(last) = p.rsplit(['\\', '/']).next() {
                if !last.is_empty() {
                    ctx.usernames.push(last.to_string());
                }
            }
        }
        if let Some(c) = &computer {
            ctx.hostnames.push(c.clone());
        }
        if let Some(l) = get("LOGONSERVER") {
            let l = l.trim_start_matches('\\').to_string();
            if !l.is_empty() {
                ctx.hostnames.push(l);
            }
        }
        if let Some(d) = get("USERDOMAIN") {
            let same_as_host = computer
                .as_ref()
                .map(|c| c.eq_ignore_ascii_case(&d))
                .unwrap_or(false);
            if !same_as_host && !d.eq_ignore_ascii_case("WORKGROUP") {
                ctx.domains.push(d);
            }
        }
        if let Some(d) = get("USERDNSDOMAIN") {
            ctx.domains.push(d);
        }
        for key in ["OneDriveCommercial", "OneDrive"] {
            if let Some(v) = get(key) {
                if let Some((_, org)) = v.rsplit_once("OneDrive - ") {
                    if !org.is_empty() {
                        ctx.domains.push(org.to_string());
                    }
                }
            }
        }
        for (k, v) in &vars {
            if SENSITIVE_KEY.is_match(k) && plausible_secret(v.trim()) {
                ctx.secret_values.push(v.trim().to_string());
            }
        }
        ctx.usernames.sort();
        ctx.usernames.dedup();
        ctx.hostnames.dedup();
        ctx.domains.dedup();
        ctx
    }
}

/// One placeholder in the audit. `original` is never serialized.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub placeholder: String,
    pub category: Category,
    pub occurrences: usize,
    #[serde(skip)]
    pub original: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactionAudit {
    pub engine_version: String,
    pub total_replacements: usize,
    pub by_category: BTreeMap<String, usize>,
    pub entries: Vec<AuditEntry>,
    pub residual_check_passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub residual_categories: Vec<String>,
}

/// Row of the local preview table (contains the original value!).
#[derive(Debug, Clone, PartialEq)]
pub struct PreviewRow {
    pub category: Category,
    pub original: String,
    pub placeholder: String,
    pub occurrences: usize,
}

// ---------------------------------------------------------------------------
// Patterns
// ---------------------------------------------------------------------------

static URL_CREDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?-u:\b)((?:https?|ftps?|socks[45]?h?|ldap|smtp|imap|pop3|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://)([^/\s@]+)@").unwrap()
});
static XML_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<([A-Za-z0-9_]*?(?:Password|Passwd|Secret|Token|ApiKey|AccessKey|PrivateKey|Credential|ConnectionString|AuthToken|SessionKey|SessionToken|Cookie)[A-Za-z0-9_]*)(?:\s[^>]*)?>([^<\r\n]+)</([A-Za-z0-9_]+)>").unwrap()
});
static AUTH_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?-u:\b)(?:Proxy-)?Authorization"?\s*[:=]\s*(?:"(Digest|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM)\s+((?:[^"\\]|\\.)+)"|(Digest|OAuth|AWS4-HMAC-SHA256|Negotiate|NTLM)\s+([^\r\n}\]]+))"#).unwrap()
});
static AUTH_SCHEME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?-u:\b)(?:Proxy-)?Authorization"?\s*[:=]\s*"?(?:Bearer|Basic|Token|ApiKey)\s+([^\s"',;}\]\r\n]{2,})"#).unwrap()
});
static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?-u:\b)([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH_?(?:TOKEN|KEY|SECRET)|AUTHORIZATION|SESSION_?(?:ID|KEY|TOKEN)|COOKIE|CONNECTION_?STRING)[A-Z0-9_]*)"?\s*[:=]\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"',;}\]\r\n]+)"#).unwrap()
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?-u:\b)Bearer\s+([A-Za-z0-9\-_.=+/]{12,})").unwrap());
static BARE_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,}|sk-(?:proj-|svcacct-|ant-api\d+-|live-|test-)?[A-Za-z0-9\-_]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|pk_(?:live|test)_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{25,}|xox[baprs]-[0-9A-Za-z\-]{10,}|glpat-[A-Za-z0-9\-_]{16,}|hf_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,})(?-u:\b)").unwrap()
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?-u:\b)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}(?-u:\b)").unwrap()
});
static PROFILE_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\\{1,2}|/)(?:users|documents and settings)(?:\\{1,2}|/)").unwrap()
});
static ONEDRIVE_ORG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(OneDrive\s*-\s*)([^\\/"'<>\r\n]+)"#).unwrap());
static EXTENDED_UNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\\{4}|\\{2})\?(?:\\{2}|\\)UNC(?:\\{2}|\\)([^\s\\/:"'<>|?*]{1,63})((?:(?:\\{2}|\\)[^\s\\/:"'<>|?*]{1,128})*)"#).unwrap()
});
static UNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\\{4}|\\{2})([^\s\\/:"'<>|?*]{1,63})((?:(?:\\{2}|\\)[^\s\\/:"'<>|?*]{1,128})+|(?:\\{2}|\\))"#).unwrap()
});
static XML_COMPUTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<Computer>([^<]+)</Computer>").unwrap());
static COMPUTER_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(?:computer|computer name|host ?name|machine name|计算机名|主机名)\s*[:：=]\s*([^\s\\/:*?<>|]{1,63})").unwrap()
});
static DEFAULT_HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{5,15}(?-u:\b)").unwrap());
static INTERNAL_FQDN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?-u:\b)[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9][a-z0-9\-]*)*\.(?:local|lan|corp|home|internal|intranet|localdomain)(?-u:\b)").unwrap()
});
static SID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)S-1-(?:5-21|12-1)(?:-\d+){3,}(?-u:\b)").unwrap());
static MAC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?-u:\b)[0-9a-f]{2}(?:([:\-])[0-9a-f]{2})(?:[:\-][0-9a-f]{2}){4}(?-u:\b)")
        .unwrap()
});
static IPV6_CANDIDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:(?-u:\b)[0-9a-f]{1,4}:[0-9a-f:]*:[0-9a-f.]*|::[0-9a-f:]*[0-9a-f.]+)(?:%[0-9a-z._\-]+)?").unwrap()
});
static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?-u:\b)").unwrap()
});
static VERSION_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:(?-u:\b)(?:[a-z_]*version|ver\.?|v|build)|版本)"?\s*[:：=#]?\s*"?\s*$"#)
        .unwrap()
});
static DEVICE_INSTANCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?-u:\b)((?:USB|HID|PCI|BTHENUM|BTHLEDEVICE|BTHLE|BTH|SWD|HDAUDIO|DISPLAY|SCSI|USBSTOR|STORAGE|NVME|ACPI|ROOT)\\{1,2}[^\\\s"'<>]+\\{1,2})([^\\\s"'<>)\]]+)"#).unwrap()
});
static XML_SERIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<([A-Za-z0-9_]*?(?:Serial(?:Number|No)?|AssetTag|ServiceTag|MachineGuid))(?:\s[^>]*)?>([^<\r\n]+)</([A-Za-z0-9_]+)>").unwrap()
});
static SERIAL_KV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)((?-u:\b)(?:serial\s*(?:number|no\.?|#)?|serialnumber|baseboardserial(?:number)?|systemserial(?:number)?|bios\s*serial(?:\s*number)?|chassis\s*serial(?:\s*number)?|disk\s*serial(?:\s*number)?|service\s*tag|asset\s*tag|machineguid|s/n|sn|uuid)"?\s*[:=]\s*|(?-u:\b)volume\s+serial\s+number\s+is\s+|序列号\s*[:：=]\s*)("[^"\r\n]{3,64}"|'[^'\r\n]{3,64}'|[A-Za-z0-9][A-Za-z0-9\-_.]{1,63}(?: [A-Za-z\-_.]*[0-9][A-Za-z0-9\-_.]*)*)"#).unwrap()
});

const UNC_SKIP_HOSTS: &[&str] = &[
    "device",
    "globalroot",
    "localhost",
    "wsl$",
    "wsl.localhost",
    "tsclient",
    "?",
    ".",
];

const UNC_SAFE_SEGMENTS: &[&str] = &[
    "public", "share", "shared", "drivers", "logs", "ipc$", "admin$", "c$", "d$", "sysvol",
    "netlogon", "print$",
];

const PROFILE_ALLOW: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "defaultuser0",
    "defaultapppool",
    "administrator",
];
const SERIAL_ALLOW: &[&str] = &[
    "default",
    "none",
    "n/a",
    "not",
    "system",
    "to",
    "0000",
    "00000000",
    "0123456789",
    "123456789",
];

/// Case-insensitive search; for pure-ASCII values with `bounded`, the hit must
/// not touch ASCII alphanumerics on either side so CJK prose never shields leaks.
fn contains_ci(hay: &str, needle: &str, bounded: bool) -> bool {
    let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(needle))) else {
        return false;
    };
    let ascii_bounded = bounded && needle.is_ascii();
    let found = re.find_iter(hay).any(|m| {
        if !ascii_bounded {
            return true;
        }
        let b = hay[..m.start()].chars().next_back();
        let a = hay[m.end()..].chars().next();
        !(b.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
            || a.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false))
    });
    found
}

fn is_ascii_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn ipv4_class(o: [u8; 4]) -> Option<Category> {
    match o {
        [0, ..] | [127, ..] | [255, ..] => None,
        [10, ..] | [192, 168, ..] | [169, 254, ..] => Some(Category::Ipv4Private),
        [172, b, ..] if (16..=31).contains(&b) => Some(Category::Ipv4Private),
        [100, b, ..] if (64..=127).contains(&b) => Some(Category::Ipv4Private),
        _ => Some(Category::Ipv4Public),
    }
}

/// Decide whether an IPv4-looking match at `range` should be redacted.
fn ipv4_at(s: &str, c: &Captures) -> Option<(Range<usize>, Category)> {
    let m = c.get(0)?;
    let before = &s[..m.start()];
    let after = &s[m.end()..];
    if before.ends_with('.') || before.ends_with(|ch: char| ch.is_ascii_digit()) {
        return None;
    }
    let mut ac = after.chars();
    if let (Some('.'), Some(d)) = (ac.next(), ac.next()) {
        if d.is_ascii_digit() {
            return None;
        }
    }
    // Version numbers ("AppVersion 10.0.1.2", "Version 1.2.3.4", "ver: 1.2.3.4") are not addresses.
    let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
    if VERSION_PREFIX.is_match(&before[line_start..]) {
        return None;
    }
    let mut o = [0u8; 4];
    for (i, slot) in o.iter_mut().enumerate() {
        *slot = c
            .get(i + 1)?
            .as_str()
            .parse::<u16>()
            .ok()
            .filter(|v| *v <= 255)? as u8;
    }
    ipv4_class(o).map(|cat| (m.range(), cat))
}

fn ipv6_at(s: &str, m: regex::Match) -> Option<Range<usize>> {
    let text = m.as_str();
    let trimmed = text.trim_end_matches('.');
    let before = s[..m.start()].chars().next_back();
    let after = s[m.start() + trimmed.len()..].chars().next();
    if before
        .map(|c| is_ascii_word_char(c) || c == '!')
        .unwrap_or(false)
    {
        return None;
    }
    if before == Some(':') {
        let prev2 = s[..m.start().saturating_sub(1)].chars().next_back();
        if prev2 == Some(':') {
            return None;
        }
    }
    if after
        .map(|c| is_ascii_word_char(c) || c == ':')
        .unwrap_or(false)
    {
        return None;
    }
    let addr = trimmed.split('%').next().unwrap_or(trimmed);
    let parsed: Ipv6Addr = addr.parse().ok()?;
    if parsed.is_loopback() || parsed.is_unspecified() {
        return None;
    }
    Some(m.start()..m.start() + trimmed.len())
}

fn is_valid_mac(s: &str, sep: &str) -> bool {
    if s.matches(sep).count() != 5 {
        return false;
    }
    let up = s.to_ascii_uppercase();
    !matches!(
        up.as_str(),
        "00:00:00:00:00:00" | "00-00-00-00-00-00" | "FF:FF:FF:FF:FF:FF" | "FF-FF-FF-FF-FF-FF"
    )
}

// ---------------------------------------------------------------------------
// Redactor
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct Redactor {
    ctx: RedactionContext,
    index: BTreeMap<(Category, String), usize>,
    counters: BTreeMap<Category, usize>,
    entries: Vec<AuditEntry>,
    discovered_users: Vec<String>,
    literal_cache: std::collections::HashMap<String, Regex>,
}

impl Redactor {
    pub fn new(ctx: RedactionContext) -> Self {
        Redactor {
            ctx,
            ..Default::default()
        }
    }

    fn normalize(cat: Category, v: &str) -> String {
        match cat {
            Category::Mac => v.to_ascii_uppercase().replace('-', ":"),
            Category::Secret | Category::Serial => v.to_string(),
            _ => v.to_lowercase(),
        }
    }

    fn placeholder(&mut self, cat: Category, original: &str) -> String {
        let key = (cat, Self::normalize(cat, original));
        if let Some(&i) = self.index.get(&key) {
            self.entries[i].occurrences += 1;
            return self.entries[i].placeholder.clone();
        }
        let n = self.counters.entry(cat).or_insert(0);
        *n += 1;
        let p = format!("<{}_{}>", cat.prefix(), n);
        self.index.insert(key, self.entries.len());
        self.entries.push(AuditEntry {
            placeholder: p.clone(),
            category: cat,
            occurrences: 1,
            original: original.to_string(),
        });
        p
    }

    /// Run `decide` on every regex match and splice in the replacements it returns.
    fn apply<F>(&mut self, s: &str, re: &Regex, mut decide: F) -> String
    where
        F: FnMut(&mut Self, &str, &Captures) -> Option<(Range<usize>, String)>,
    {
        let caps: Vec<Captures> = re.captures_iter(s).collect();
        if caps.is_empty() {
            return s.to_string();
        }
        // Never touch text inside a placeholder we (or an earlier pass) already wrote,
        // e.g. a secret literal "user" must not turn `<USER_1>` into `<<SECRET_1>_1>`.
        let protected: Vec<Range<usize>> = PLACEHOLDER.find_iter(s).map(|m| m.range()).collect();
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for c in &caps {
            let whole = c.get(0).map(|m| m.range()).unwrap_or(0..0);
            if protected
                .iter()
                .any(|p| whole.start < p.end && p.start < whole.end)
            {
                continue;
            }
            if let Some((r, rep)) = decide(self, s, c) {
                if r.start < last {
                    continue;
                }
                out.push_str(&s[last..r.start]);
                out.push_str(&rep);
                last = r.end;
            }
        }
        out.push_str(&s[last..]);
        out
    }

    fn replace_literal(
        &mut self,
        s: &str,
        value: &str,
        cat: Category,
        word_boundary: bool,
    ) -> String {
        if !s.to_lowercase().contains(&value.to_lowercase()) {
            return s.to_string();
        }
        let re = match self.literal_cache.get(value) {
            Some(r) => r.clone(),
            None => {
                let Ok(r) = Regex::new(&format!("(?i){}", regex::escape(value))) else {
                    return s.to_string();
                };
                self.literal_cache.insert(value.to_string(), r.clone());
                r
            }
        };
        let ascii_bounded = word_boundary && value.is_ascii();
        self.apply(s, &re, |me, s, c| {
            let m = c.get(0)?;
            if ascii_bounded {
                let b = s[..m.start()].chars().next_back();
                let a = s[m.end()..].chars().next();
                if b.map(|ch| ch.is_ascii_alphanumeric()).unwrap_or(false)
                    || a.map(|ch| ch.is_ascii_alphanumeric()).unwrap_or(false)
                {
                    return None;
                }
            }
            Some((m.range(), me.placeholder(cat, m.as_str())))
        })
    }

    fn pass_profiles(&mut self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        let matches: Vec<Range<usize>> = PROFILE_PREFIX.find_iter(s).map(|m| m.range()).collect();
        for r in matches {
            if r.start < last {
                continue;
            }
            let start = r.end;
            let rest = &s[start..];

            // Detect whether this profile path started inside quotes (e.g. `"C:\Users\Zhao Ming"`).
            let before = &s[..r.start];
            let line_before = before
                .rsplit_once(['\n', '\r'])
                .map(|(_, tail)| tail)
                .unwrap_or(before);
            let quote_char = line_before.rfind(['"', '\'']).and_then(|qi| {
                let between = &line_before[qi + 1..];
                // Only treat as enclosing quote if everything between quote and `\Users\`
                // looks like a drive/namespace prefix without whitespace.
                if between.len() <= 16 && !between.chars().any(char::is_whitespace) {
                    line_before[qi..].chars().next()
                } else {
                    None
                }
            });

            let stop = rest
                .find(|c: char| {
                    matches!(
                        c,
                        '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\r' | '\n' | '\t'
                    ) || quote_char == Some(c)
                })
                .unwrap_or(rest.len());
            let terminated_by_sep = rest[stop..].starts_with(['\\', '/']);
            let terminated_by_quote = quote_char
                .map(|q| rest[stop..].starts_with(q))
                .unwrap_or(false);

            let name = if terminated_by_sep || terminated_by_quote {
                // Full path component bounded by a subdirectory separator or closing quote.
                // Never truncate to a shorter known-username prefix (e.g. `Li` vs `Li Ming`
                // or `小明` vs `小明王`).
                &rest[..stop]
            } else {
                // Unquoted, no trailing separator: try known usernames (longest first) with a
                // clean delimiter boundary so spaced names like `C:\Users\John Doe` stay intact
                // without splitting longer names like `小明王`.
                let mut known_users = self.ctx.usernames.clone();
                known_users.sort_by_key(|u| std::cmp::Reverse(u.len()));
                let known_match = known_users.iter().find_map(|u| {
                    if u.is_empty() || rest.len() < u.len() {
                        return None;
                    }
                    let prefix = rest.get(..u.len())?;
                    if !prefix.eq_ignore_ascii_case(u) {
                        return None;
                    }
                    let next = rest[u.len()..].chars().next();
                    let ok_end = match next {
                        None => true,
                        Some(c) => {
                            c.is_whitespace()
                                || matches!(
                                    c,
                                    '\\' | '/'
                                        | '.'
                                        | ','
                                        | ';'
                                        | ')'
                                        | ']'
                                        | '}'
                                        | '"'
                                        | '\''
                                        | ':'
                                        | '，'
                                        | '。'
                                        | '；'
                                        | '）'
                                )
                        }
                    };
                    ok_end.then_some(prefix)
                });
                if let Some(km) = known_match {
                    km
                } else {
                    let n = rest[..stop].split(char::is_whitespace).next().unwrap_or("");
                    n.trim_end_matches(['.', ',', ';', ')', '\'', '，', '。', '；', '）'])
                }
            };
            if name.is_empty()
                || name.starts_with('<')
                || PROFILE_ALLOW.contains(&name.to_lowercase().as_str())
            {
                continue;
            }
            if !self
                .discovered_users
                .iter()
                .any(|u| u.eq_ignore_ascii_case(name))
            {
                self.discovered_users.push(name.to_string());
            }
            let p = self.placeholder(Category::Username, name);
            out.push_str(&s[last..start]);
            out.push_str(&p);
            last = start + name.len();
        }
        out.push_str(&s[last..]);
        out
    }

    fn redact_unc_tail(&mut self, tail: &str) -> String {
        // Walk separator + segment pairs, preserving safe share names and diagnostic binaries
        // while redacting custom share/directory names (e.g. `\共享\项目`).
        let mut res = String::with_capacity(tail.len());
        let mut i = 0;
        let bytes = tail.as_bytes();
        while i < bytes.len() {
            let sep_start = i;
            while i < bytes.len() && bytes[i] == b'\\' {
                i += 1;
            }
            res.push_str(&tail[sep_start..i]);
            let seg_start = i;
            while i < bytes.len() && bytes[i] != b'\\' {
                i += 1;
            }
            let seg = &tail[seg_start..i];
            if seg.is_empty() {
                continue;
            }
            let low = seg.to_ascii_lowercase();
            let keep = seg.starts_with('<')
                || UNC_SAFE_SEGMENTS.contains(&low.as_str())
                || low.ends_with(".exe")
                || low.ends_with(".dll")
                || low.ends_with(".sys")
                || low.ends_with(".dmp")
                || low.ends_with(".evtx")
                || low.ends_with(".log")
                || low.ends_with(".etl");
            if keep {
                res.push_str(seg);
            } else {
                res.push_str(&self.placeholder(Category::Domain, seg));
            }
        }
        res
    }

    fn pass_literals(&mut self, s: &str) -> String {
        let mut lits: Vec<(String, Category, bool)> = Vec::new();
        let users: Vec<String> = self
            .ctx
            .usernames
            .iter()
            .chain(self.discovered_users.iter())
            .cloned()
            .collect();
        for u in users {
            lits.push((u, Category::Username, true));
        }
        for h in self.ctx.hostnames.clone() {
            lits.push((h, Category::Hostname, true));
        }
        for d in self.ctx.domains.clone() {
            lits.push((d, Category::Domain, true));
        }
        for v in self.ctx.serials.clone() {
            lits.push((v, Category::Serial, true));
        }
        for v in self.ctx.secret_values.clone() {
            lits.push((v, Category::Secret, false));
        }
        lits.retain(|(v, cat, _)| {
            let min = if *cat == Category::Secret { 4 } else { 2 };
            v.chars().count() >= min
                && !v.starts_with('<')
                && !PROFILE_ALLOW.contains(&v.to_lowercase().as_str())
        });
        // Longest first so "john.smith" wins over "john"; ties broken alphabetically for determinism.
        lits.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
        lits.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
        let mut s = s.to_string();
        for (v, cat, wb) in lits {
            s = self.replace_literal(&s, &v, cat, wb);
        }
        s
    }

    /// Redact one string.
    ///
    /// Credential/secret passes run FIRST so an embedded IP/email/username inside a secret
    /// (e.g. `password="prefix-10.23.45.67-suffix"`) cannot partially replace the value and
    /// shield the surrounding secret from full removal.
    pub fn redact(&mut self, input: &str) -> String {
        let mut s = self.apply(input, &AUTH_DIGEST, |me, _, c| {
            let g = c.get(2).or_else(|| c.get(4))?;
            let v = g.as_str().trim();
            if v.is_empty() || is_sole_placeholder(v) {
                return None;
            }
            Some((g.range(), me.placeholder(Category::Secret, v)))
        });
        s = self.apply(&s, &XML_SECRET, |me, _, c| {
            let open = c.get(1)?.as_str();
            let val = c.get(2)?;
            let close = c.get(3)?.as_str();
            if !open.eq_ignore_ascii_case(close) {
                return None;
            }
            let t = val.as_str().trim();
            if t.is_empty() || is_redacted_secret_value(t) {
                return None;
            }
            Some((val.range(), me.placeholder(Category::Secret, t)))
        });
        s = self.apply(&s, &SECRET_ASSIGN, |me, _, c| {
            let g = c.get(2)?;
            let raw = g.as_str();
            let quoted = (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2);
            let inner = if quoted { &raw[1..raw.len() - 1] } else { raw };
            if inner.is_empty()
                || is_redacted_secret_value(inner)
                || (!quoted && is_bare_auth_scheme(inner))
            {
                return None;
            }
            let range = if quoted {
                (g.start() + 1)..(g.end() - 1)
            } else {
                g.range()
            };
            Some((range, me.placeholder(Category::Secret, inner)))
        });
        s = self.apply(&s, &AUTH_SCHEME, |me, _, c| {
            let g = c.get(1)?;
            if is_sole_placeholder(g.as_str()) {
                return None;
            }
            Some((g.range(), me.placeholder(Category::Secret, g.as_str())))
        });
        s = self.apply(&s, &URL_CREDS, |me, _, c| {
            let g = c.get(2)?;
            if is_sole_placeholder(g.as_str()) {
                return None;
            }
            Some((g.range(), me.placeholder(Category::Secret, g.as_str())))
        });
        s = self.apply(&s, &BEARER, |me, _, c| {
            let g = c.get(1)?;
            if is_sole_placeholder(g.as_str()) {
                return None;
            }
            Some((g.range(), me.placeholder(Category::Secret, g.as_str())))
        });
        s = self.apply(&s, &BARE_TOKEN, |me, _, c| {
            let m = c.get(0)?;
            Some((m.range(), me.placeholder(Category::Secret, m.as_str())))
        });
        s = self.apply(&s, &EMAIL, |me, _, c| {
            let m = c.get(0)?;
            Some((m.range(), me.placeholder(Category::Email, m.as_str())))
        });
        s = self.pass_profiles(&s);
        s = self.pass_literals(&s);
        s = self.apply(&s, &ONEDRIVE_ORG, |me, _, c| {
            let g = c.get(2)?;
            let org = g.as_str().trim();
            if org.is_empty() || org.starts_with('<') {
                return None;
            }
            Some((g.range(), me.placeholder(Category::Domain, org)))
        });
        s = self.apply(&s, &EXTENDED_UNC, |me, _, c| {
            let host = c.get(1)?;
            let tail = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let whole_start = host.start();
            let whole_end = c.get(0)?.end();
            let host_rep = if host.as_str().starts_with('<')
                || UNC_SKIP_HOSTS.contains(&host.as_str().to_lowercase().as_str())
            {
                host.as_str().to_string()
            } else {
                me.placeholder(Category::Hostname, host.as_str())
            };
            let tail_rep = me.redact_unc_tail(tail);
            Some((whole_start..whole_end, format!("{host_rep}{tail_rep}")))
        });
        s = self.apply(&s, &UNC, |me, s, c| {
            // A UNC path starts a token; `C:\\Users\\` (JSON-escaped) must not match.
            let prev = s[..c.get(0)?.start()].chars().next_back();
            if prev
                .map(|p| !(p.is_whitespace() || "\"'(=,[;：:".contains(p)) || p == ':')
                .unwrap_or(false)
            {
                return None;
            }
            let host = c.get(1)?;
            let l = host.as_str().to_lowercase();
            if host.as_str().starts_with('<') || UNC_SKIP_HOSTS.contains(&l.as_str()) {
                return None;
            }
            let tail = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let host_rep = me.placeholder(Category::Hostname, host.as_str());
            let tail_rep = me.redact_unc_tail(tail);
            Some((
                host.start()..c.get(0)?.end(),
                format!("{host_rep}{tail_rep}"),
            ))
        });
        for re in [&*XML_COMPUTER, &*COMPUTER_LINE] {
            s = self.apply(&s, re, |me, _, c| {
                let g = c.get(1)?;
                if g.as_str().starts_with('<') {
                    return None;
                }
                Some((
                    g.range(),
                    me.placeholder(Category::Hostname, g.as_str().trim()),
                ))
            });
        }
        s = self.apply(&s, &DEFAULT_HOST, |me, _, c| {
            let m = c.get(0)?;
            Some((m.range(), me.placeholder(Category::Hostname, m.as_str())))
        });
        s = self.apply(&s, &INTERNAL_FQDN, |me, _, c| {
            let m = c.get(0)?;
            Some((m.range(), me.placeholder(Category::Domain, m.as_str())))
        });
        s = self.apply(&s, &SID, |me, _, c| {
            let m = c.get(0)?;
            Some((m.range(), me.placeholder(Category::Sid, m.as_str())))
        });
        s = self.apply(&s, &MAC, |me, _, c| {
            let m = c.get(0)?;
            let sep = c.get(1)?.as_str();
            if !is_valid_mac(m.as_str(), sep) {
                return None;
            }
            Some((m.range(), me.placeholder(Category::Mac, m.as_str())))
        });
        s = self.apply(&s, &IPV6_CANDIDATE, |me, s, c| {
            let r = ipv6_at(s, c.get(0)?)?;
            let orig = s[r.clone()].to_string();
            Some((r, me.placeholder(Category::Ipv6, &orig)))
        });
        s = self.apply(&s, &IPV4, |me, s, c| {
            let (r, cat) = ipv4_at(s, c)?;
            let orig = s[r.clone()].to_string();
            Some((r, me.placeholder(cat, &orig)))
        });
        s = self.apply(&s, &DEVICE_INSTANCE, |me, _, c| {
            let g = c.get(2)?;
            let v = g.as_str();
            if v.len() < 3
                || v.starts_with('<')
                || SERIAL_ALLOW.contains(&v.to_lowercase().as_str())
            {
                return None;
            }
            Some((g.range(), me.placeholder(Category::DeviceId, v)))
        });
        s = self.apply(&s, &XML_SERIAL, |me, _, c| {
            let open = c.get(1)?.as_str();
            let val = c.get(2)?;
            let close = c.get(3)?.as_str();
            if !open.eq_ignore_ascii_case(close) {
                return None;
            }
            let t = val.as_str().trim();
            if t.len() < 3
                || is_sole_placeholder(t)
                || SERIAL_ALLOW.contains(&t.to_lowercase().as_str())
                || t.to_ascii_lowercase().starts_with("to be filled")
            {
                return None;
            }
            Some((val.range(), me.placeholder(Category::Serial, t)))
        });
        s = self.apply(&s, &SERIAL_KV, |me, _, c| {
            let g = c.get(2)?;
            let raw = g.as_str();
            let quoted = (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2);
            let inner = if quoted { &raw[1..raw.len() - 1] } else { raw };
            let trimmed = inner.trim();
            if trimmed.len() < 4
                || is_sole_placeholder(trimmed)
                || SERIAL_ALLOW.contains(&trimmed.to_lowercase().as_str())
                || trimmed.to_ascii_lowercase().starts_with("to be filled")
            {
                return None;
            }
            let range = if quoted {
                (g.start() + 1)..(g.end() - 1)
            } else {
                g.range()
            };
            Some((range, me.placeholder(Category::Serial, trimmed)))
        });
        s
    }

    /// Redact every string in a JSON value tree (object keys are schema names and are kept).
    ///
    /// A bare dotted number under a key that names a version (`AppVersion`,
    /// `ModuleVersion`, `driver_version`) is kept: it is a version, not an IPv4
    /// address, and it is often the most useful clue in a crash report.
    pub fn redact_json(&mut self, v: &mut Value) {
        self.redact_json_keyed(v, None)
    }

    fn redact_json_keyed(&mut self, v: &mut Value, key: Option<&str>) {
        match v {
            Value::String(s) => {
                let is_version_key = key
                    .map(|k| k.to_ascii_lowercase().contains("version"))
                    .unwrap_or(false);
                if is_version_key && VERSION_ONLY.is_match(s) {
                    return;
                }
                *s = self.redact(s)
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.redact_json_keyed(x, key)),
            Value::Object(o) => o
                .iter_mut()
                .for_each(|(k, x)| self.redact_json_keyed(x, Some(k))),
            _ => {}
        }
    }

    /// Re-scan redacted `outputs` for leftovers. Returns the categories that leaked.
    pub fn residual_check(&self, outputs: &[&str]) -> Vec<String> {
        self.residual_check_inner(outputs, false)
    }

    /// Re-scan rendered documents (Markdown / JSON) where fixed report/schema keywords
    /// (`info`, `warn`, `error`, `low`, `medium`, `high`, `none`, `unknown`, `wake`, ...)
    /// appear as structural labels rather than user data.
    pub fn residual_check_rendered(&self, outputs: &[&str]) -> Vec<String> {
        self.residual_check_inner(outputs, true)
    }

    fn residual_check_inner(&self, outputs: &[&str], skip_schema_words: bool) -> Vec<String> {
        const SCHEMA_WORDS: &[&str] = &[
            "info", "warn", "warning", "error", "crit", "critical", "low", "medium", "high",
            "none", "unknown", "true", "false", "wake", "system", "event", "events", "driver",
            "drivers", "process", "service", "device", "sleep", "active", "passed", "failed",
            "wincause", "windows", "build", "level", "source", "value", "field", "model", "time",
            "utc", "yes", "no", "s3", "s0",
        ];
        let is_schema_word =
            |s: &str| skip_schema_words && SCHEMA_WORDS.contains(&s.to_ascii_lowercase().as_str());
        let mut leaked: Vec<String> = Vec::new();
        let mut note = |c: &str| {
            if !leaked.iter().any(|l| l == c) {
                leaked.push(c.to_string());
            }
        };
        let min_chars = |s: &str| if s.is_ascii() { 3 } else { 2 };
        let ctx_items: Vec<(&str, Category, bool)> = self
            .ctx
            .usernames
            .iter()
            .map(|s| (s.as_str(), Category::Username, true))
            .chain(
                self.ctx
                    .hostnames
                    .iter()
                    .map(|s| (s.as_str(), Category::Hostname, true)),
            )
            .chain(
                self.ctx
                    .domains
                    .iter()
                    .map(|s| (s.as_str(), Category::Domain, true)),
            )
            .chain(
                self.ctx
                    .serials
                    .iter()
                    .map(|s| (s.as_str(), Category::Serial, false)),
            )
            .chain(
                self.ctx
                    .secret_values
                    .iter()
                    .map(|s| (s.as_str(), Category::Secret, false)),
            )
            .filter(|(s, _, _)| {
                s.chars().count() >= min_chars(s)
                    && !s.starts_with('<')
                    && !is_schema_word(s)
                    && !PROFILE_ALLOW.contains(&s.to_lowercase().as_str())
            })
            .collect();
        for out in outputs {
            for e in &self.entries {
                if e.original.chars().count() < min_chars(&e.original)
                    || is_schema_word(&e.original)
                {
                    continue;
                }
                let bounded = !matches!(e.category, Category::Secret | Category::Serial);
                if contains_ci(out, &e.original, bounded) {
                    note(e.category.name());
                }
            }
            for &(val, cat, bounded) in &ctx_items {
                if contains_ci(out, val, bounded) {
                    note(cat.name());
                }
            }
            if EMAIL.is_match(out) {
                note("email");
            }
            if URL_CREDS.captures_iter(out).any(|c| {
                c.get(2)
                    .map(|m| !is_sole_placeholder(m.as_str()))
                    .unwrap_or(false)
            }) {
                note("secret");
            }
            if AUTH_DIGEST.captures_iter(out).any(|c| {
                c.get(2)
                    .or_else(|| c.get(4))
                    .map(|m| !is_sole_placeholder(m.as_str()))
                    .unwrap_or(false)
            }) || AUTH_SCHEME.captures_iter(out).any(|c| {
                c.get(1)
                    .map(|m| !is_sole_placeholder(m.as_str()))
                    .unwrap_or(false)
            }) || BEARER.captures_iter(out).any(|c| {
                c.get(1)
                    .map(|m| !is_sole_placeholder(m.as_str()))
                    .unwrap_or(false)
            }) || BARE_TOKEN.is_match(out)
                || XML_SECRET
                    .captures_iter(out)
                    .any(|c| match (c.get(1), c.get(2), c.get(3)) {
                        (Some(o), Some(v), Some(cl))
                            if o.as_str().eq_ignore_ascii_case(cl.as_str()) =>
                        {
                            let t = v.as_str().trim();
                            !t.is_empty() && !is_redacted_secret_value(t)
                        }
                        _ => false,
                    })
                || SECRET_ASSIGN.captures_iter(out).any(|c| {
                    let Some(g) = c.get(2) else {
                        return false;
                    };
                    let raw = g.as_str();
                    let quoted = (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2);
                    let inner = if quoted { &raw[1..raw.len() - 1] } else { raw };
                    !inner.is_empty()
                        && !is_redacted_secret_value(inner)
                        && (quoted || !is_bare_auth_scheme(inner))
                })
            {
                note("secret");
            }
            if EXTENDED_UNC.captures_iter(out).any(|c| {
                c.get(1)
                    .map(|h| {
                        !is_sole_placeholder(h.as_str())
                            && !UNC_SKIP_HOSTS.contains(&h.as_str().to_lowercase().as_str())
                    })
                    .unwrap_or(false)
            }) {
                note("hostname");
            }
            if DEVICE_INSTANCE.captures_iter(out).any(|c| {
                c.get(2)
                    .map(|v| {
                        let s = v.as_str();
                        s.len() >= 3
                            && !is_sole_placeholder(s)
                            && !SERIAL_ALLOW.contains(&s.to_lowercase().as_str())
                    })
                    .unwrap_or(false)
            }) {
                note("device_id");
            }
            if XML_SERIAL
                .captures_iter(out)
                .any(|c| match (c.get(1), c.get(2), c.get(3)) {
                    (Some(o), Some(v), Some(cl))
                        if o.as_str().eq_ignore_ascii_case(cl.as_str()) =>
                    {
                        let t = v.as_str().trim();
                        t.len() >= 3
                            && !is_sole_placeholder(t)
                            && !SERIAL_ALLOW.contains(&t.to_lowercase().as_str())
                            && !t.to_ascii_lowercase().starts_with("to be filled")
                    }
                    _ => false,
                })
                || SERIAL_KV.captures_iter(out).any(|c| {
                    let Some(g) = c.get(2) else {
                        return false;
                    };
                    let raw = g.as_str();
                    let quoted = (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2);
                    let inner = if quoted { &raw[1..raw.len() - 1] } else { raw }.trim();
                    inner.len() >= 4
                        && !is_sole_placeholder(inner)
                        && !SERIAL_ALLOW.contains(&inner.to_lowercase().as_str())
                        && !inner.to_ascii_lowercase().starts_with("to be filled")
                })
            {
                note("serial");
            }
            if SID.is_match(out) {
                note("sid");
            }
            for c in MAC.captures_iter(out) {
                if let (Some(m), Some(sep)) = (c.get(0), c.get(1)) {
                    if is_valid_mac(m.as_str(), sep.as_str()) {
                        note("mac");
                    }
                }
            }
            for c in IPV4.captures_iter(out) {
                if ipv4_at(out, &c).is_some() {
                    note("ipv4");
                }
            }
            for m in IPV6_CANDIDATE.find_iter(out) {
                if ipv6_at(out, m).is_some() {
                    note("ipv6");
                }
            }
        }
        leaked
    }

    pub fn audit(&self, residual: Vec<String>) -> RedactionAudit {
        let mut by_category = BTreeMap::new();
        for e in &self.entries {
            *by_category
                .entry(e.category.name().to_string())
                .or_insert(0) += e.occurrences;
        }
        RedactionAudit {
            engine_version: ENGINE_VERSION.to_string(),
            total_replacements: self.entries.iter().map(|e| e.occurrences).sum(),
            by_category,
            entries: self.entries.clone(),
            residual_check_passed: residual.is_empty(),
            residual_categories: residual,
        }
    }

    /// Local-only preview rows (contain original values).
    pub fn preview(&self) -> Vec<PreviewRow> {
        self.entries
            .iter()
            .map(|e| PreviewRow {
                category: e.category,
                original: e.original.clone(),
                placeholder: e.placeholder.clone(),
                occurrences: e.occurrences,
            })
            .collect()
    }
}
