//! Pure domain logic: identity, lifecycle state machine, cursor math,
//! timestamps, sanitisation. No I/O — everything here is unit-tested.

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub const IDENTITY_VERSION: &str = "v1";
pub const ENDPOINT_HOST_MAX: usize = 255;
pub const TITLE_MAX: usize = 511;
/// DefectDojo `Finding.file_path` max_length; longer values are rejected with
/// HTTP 400 ("Ensure this field has no more than 4000 characters.").
pub const FILE_PATH_MAX: usize = 4000;

// ---------------------------------------------------------------- time

/// Parse Defender timestamps: RFC 3339 (variable fractional precision) or the
/// space-separated baseline form `2026-06-16 00:35:10`, which is documented UTC.
pub fn parse_source_ts(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|n| DateTime::<Utc>::from_naive_utc_and_offset(n, Utc))
}

pub fn floor_to_second(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(t.timestamp(), 0).unwrap_or(t)
}

pub fn rfc3339_utc(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// §6.3: candidate = floor(max event time) - overlap, never backwards.
pub fn next_cursor(
    before: DateTime<Utc>,
    max_event: DateTime<Utc>,
    overlap_secs: i64,
) -> DateTime<Utc> {
    let candidate = floor_to_second(max_event) - Duration::seconds(overlap_secs.max(0));
    std::cmp::max(before, candidate)
}

/// §6.2: requested_since = max(cursor, now - max_lookback). Returns (value, clamped).
pub fn requested_since(
    cursor: DateTime<Utc>,
    now: DateTime<Utc>,
    max_lookback_hours: u64,
) -> (DateTime<Utc>, bool) {
    let earliest = now - Duration::hours(max_lookback_hours as i64);
    if cursor < earliest {
        (earliest, true)
    } else {
        (cursor, false)
    }
}

// ------------------------------------------------------- UTF-8 helpers

/// Truncate to at most `max` bytes on a valid char boundary. Never panics.
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Short stable hash for safe logging of an otherwise-sensitive identifier
/// (§10.1: "source event ID hash", §10.4: avoid high-cardinality raw ids).
pub fn source_hash12(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes())[..6])
}

pub fn machine_hash12(machine_id: &str) -> String {
    source_hash12(machine_id)
}

// ---------------------------------------------------- host sanitisation

/// §3.8 canonical endpoint host sanitisation.
pub fn sanitize_hostname(raw: &str, machine_id: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in raw.trim().chars() {
        let allowed = c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_';
        if allowed {
            out.push(c);
            in_run = false;
        } else if !in_run && !out.is_empty() {
            out.push('-');
            in_run = true;
        }
    }
    let cleaned = out.trim_matches(|c| c == '-' || c == '.').to_string();
    let hash = machine_hash12(machine_id);
    let mut host = if cleaned.is_empty() {
        format!("device-{hash}")
    } else {
        cleaned
    };
    if host.len() > ENDPOINT_HOST_MAX {
        let keep = ENDPOINT_HOST_MAX - 13; // '-' + 12 hex chars
        let cut = truncate_utf8(&host, keep)
            .trim_end_matches(['-', '.'])
            .to_string();
        host = if cut.is_empty() {
            format!("device-{hash}")
        } else {
            format!("{cut}-{hash}")
        };
    }
    host
}

/// Display name for a Product: original hostname, or deterministic fallback.
pub fn display_name(original: Option<&str>, machine_id: &str) -> String {
    match original.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => truncate_utf8(h, ENDPOINT_HOST_MAX).to_string(),
        None => format!("device-{}", machine_hash12(machine_id)),
    }
}

// --------------------------------------------------------- identity

#[derive(Debug, Clone)]
pub struct Occurrence {
    pub machine_id: String,
    pub vendor: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub cve: Option<String>,
}

fn push_part(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

impl Occurrence {
    /// §4.1 canonical hashed occurrence identity. Length-prefixed serialisation
    /// avoids delimiter collisions; machine ID and CVE compare case-insensitively.
    pub fn key(&self) -> String {
        fn norm<'a>(o: &'a Option<String>, dflt: &'a str) -> &'a str {
            o.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(dflt)
        }
        let mut buf = Vec::new();
        push_part(&mut buf, IDENTITY_VERSION);
        push_part(&mut buf, &self.machine_id.trim().to_lowercase());
        push_part(&mut buf, norm(&self.vendor, "UNKNOWN-VENDOR"));
        push_part(&mut buf, norm(&self.name, "UNKNOWN-SOFTWARE"));
        push_part(&mut buf, norm(&self.version, "UNKNOWN-VERSION"));
        let cve = norm(&self.cve, "NO-CVE").to_uppercase();
        push_part(&mut buf, &cve);
        format!(
            "defender-xdr:{IDENTITY_VERSION}:sha256:{}",
            hex(&Sha256::digest(&buf))
        )
    }
}

// ---------------------------------------------------------- lifecycle

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    New,
    Updated,
    Fixed,
}

impl Status {
    /// Case-insensitive after trimming (§5.1).
    pub fn parse(s: &str) -> Option<Status> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Some(Status::New),
            "updated" => Some(Status::Updated),
            "fixed" => Some(Status::Fixed),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::New => "New",
            Status::Updated => "Updated",
            Status::Fixed => "Fixed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingState {
    Absent,
    Ordinary {
        active: bool,
        mitigated: bool,
    },
    /// false_p, out_of_scope, or risk_accepted is set remotely.
    Exceptioned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Refresh,
    Reopen,
    Mitigate,
    /// Descriptive refresh only; lifecycle and exception fields omitted (§5.3).
    RefreshExceptioned,
    FixedAbsent,
}

pub fn decide(status: Status, state: FindingState) -> Action {
    use Action::*;
    use FindingState::*;
    use Status::*;
    match (status, state) {
        (New | Updated, Absent) => Create,
        (New | Updated, Ordinary { active, mitigated }) => {
            if !active || mitigated {
                Reopen
            } else {
                Refresh
            }
        }
        (New | Updated, Exceptioned) => RefreshExceptioned,
        (Fixed, Absent) => FixedAbsent,
        (Fixed, Ordinary { .. } | Exceptioned) => Mitigate,
    }
}

// ------------------------------------------------- event ordering / RBAC

/// Ordering tuple: (eventTimestamp, eventId, normalisedStatus).
pub type EventTuple = (DateTime<Utc>, String, String);

/// §5.2: stale when the event tuple is <= the stored tuple.
pub fn is_stale(event: &EventTuple, stored: &EventTuple) -> bool {
    event <= stored
}

#[derive(Debug, Clone)]
pub struct Event {
    pub key: String,
    pub ts: DateTime<Utc>,
    pub id: String,
    pub status: Status,
    pub index: usize,
}

#[derive(Debug, Clone)]
pub struct ResolvedEvent {
    pub event_index: usize,
    pub status: Status,
    pub rbac_move: bool,
    pub tuple: EventTuple,
}

/// Sort by (ts, id, status) and resolve same-(occurrence, ts) groups (§5.2, §2.6).
/// A group containing both Fixed and New/Updated is an RBAC move: the New
/// representation wins, the pair counts as one transition, Finding stays active.
pub fn resolve_events(mut events: Vec<Event>) -> Vec<ResolvedEvent> {
    events
        .sort_by(|a, b| (&a.ts, &a.id, a.status.as_str()).cmp(&(&b.ts, &b.id, b.status.as_str())));
    let mut groups: HashMap<(String, DateTime<Utc>), Vec<usize>> = HashMap::new();
    for (i, e) in events.iter().enumerate() {
        groups.entry((e.key.clone(), e.ts)).or_default().push(i);
    }
    let mut seen: HashSet<(String, DateTime<Utc>)> = HashSet::new();
    let mut out = Vec::new();
    for e in &events {
        let gkey = (e.key.clone(), e.ts);
        if !seen.insert(gkey.clone()) {
            continue;
        }
        let idxs = &groups[&gkey];
        let has_fixed = idxs.iter().any(|&k| events[k].status == Status::Fixed);
        let new_pos = idxs
            .iter()
            .rposition(|&k| events[k].status != Status::Fixed);
        let (chosen, rbac_move) = match (has_fixed, new_pos) {
            (true, Some(p)) => (idxs[p], true),
            _ => (*idxs.last().expect("non-empty group"), false),
        };
        let ce = &events[chosen];
        out.push(ResolvedEvent {
            event_index: ce.index,
            status: ce.status,
            rbac_move,
            tuple: (ce.ts, ce.id.clone(), ce.status.as_str().to_string()),
        });
    }
    out.sort_by(|a, b| a.tuple.cmp(&b.tuple));
    out
}

// ------------------------------------------------------- severity / exploit

pub fn normalise_severity(s: Option<&str>) -> &'static str {
    match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => "Critical",
        Some("high") => "High",
        Some("medium") => "Medium",
        Some("low") => "Low",
        _ => "Info",
    }
}

pub fn numerical_severity(sev: &str) -> &'static str {
    match sev {
        "Critical" => "S0",
        "High" => "S1",
        "Medium" => "S2",
        "Low" => "S3",
        _ => "S4",
    }
}

/// §4.3. Returns (verified, unknown_level_observed).
pub fn exploit_verified(available: Option<bool>, level: Option<&str>) -> (bool, bool) {
    if available == Some(true) {
        return (true, false);
    }
    match level
        .map(|l| l.trim().to_ascii_lowercase().replace([' ', '_', '-'], ""))
        .as_deref()
    {
        None => (false, false),
        Some("noexploit" | "none" | "unknown" | "unproven") => (false, false),
        Some(
            "exploitverified" | "exploited" | "exploitpublic" | "public" | "exploitactive"
            | "active" | "inthewild" | "exploitinthewild",
        ) => (true, false),
        Some(_) => (false, true),
    }
}

// ------------------------------------------------------------- machines

/// §7.3: missing/null eligible; case-insensitive "Active" eligible; else not.
pub fn machine_eligible(health: Option<&str>) -> bool {
    match health {
        None => true,
        Some(s) => s.trim().eq_ignore_ascii_case("active"),
    }
}

// ---------------------------------------------------------- finding text

pub fn recommended_update_text(r: Option<&str>) -> Option<String> {
    r.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// §4.2 mitigation: recommended update/KB when present, else vendor guidance.
/// Appends the recommended-update URL as a markdown link when available.
pub fn mitigation_text(
    recommended: Option<&str>,
    url: Option<&str>,
    software: Option<&str>,
) -> Option<String> {
    let mut text = recommended_update_text(recommended).or_else(|| {
        software
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("Apply the vendor's security guidance for {n}."))
    });
    if let Some(u) = url.map(str::trim).filter(|s| !s.is_empty()) {
        let link = format!("[Recommended security update]({u})");
        text = Some(match text {
            Some(t) => format!("{t}\n{link}"),
            None => link,
        });
    }
    text
}

pub fn finding_title(
    cve: Option<&str>,
    name: Option<&str>,
    version: Option<&str>,
    device: &str,
) -> String {
    fn pick<'a>(o: Option<&'a str>, dflt: &'a str) -> &'a str {
        o.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(dflt)
    }
    let t = format!(
        "{} on {} {} [{}]",
        pick(cve, "NO-CVE"),
        pick(name, "UNKNOWN-SOFTWARE"),
        pick(version, "UNKNOWN-VERSION"),
        device
    );
    truncate_utf8(&t, TITLE_MAX).to_string()
}

/// Append `label: value\n` when value is present and non-empty. Deterministic.
pub fn desc_line(s: &mut String, label: &str, value: Option<&str>) {
    if let Some(v) = value {
        let v = v.trim();
        if !v.is_empty() {
            s.push_str(label);
            s.push_str(": ");
            s.push_str(v);
            s.push('\n');
        }
    }
}

pub fn ownership_marker(machine_id: &str) -> String {
    format!(
        "MachineId: [{machine_id}](https://security.microsoft.com/machines/v2/{machine_id}/overview)"
    )
}

pub struct MachineDesc<'a> {
    pub machine_id: &'a str,
    pub original_hostname: Option<&'a str>,
    pub os_platform: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub os_architecture: Option<&'a str>,
    /// Source field `version` (OS version on this tenant; agent version on some).
    pub version: Option<&'a str>,
    pub os_build: Option<&'a str>,
    pub last_seen: Option<&'a str>,
    pub health_status: Option<&'a str>,
    pub onboarding_status: Option<&'a str>,
    pub managed_by: Option<&'a str>,
}

pub fn product_description(base: &str, m: &MachineDesc) -> String {
    let mut s = String::new();
    s.push_str(base.trim());
    s.push('\n');
    s.push_str(&ownership_marker(m.machine_id));
    s.push('\n');
    desc_line(&mut s, "Hostname", m.original_hostname);
    desc_line(&mut s, "OS Platform", m.os_platform);
    desc_line(&mut s, "Version", m.version);
    desc_line(&mut s, "OS Build", m.os_build);
    desc_line(&mut s, "OS Version", m.os_version);
    desc_line(&mut s, "OS Architecture", m.os_architecture);
    desc_line(&mut s, "Last Seen", m.last_seen);
    desc_line(&mut s, "Health Status", m.health_status);
    desc_line(&mut s, "Onboarding Status", m.onboarding_status);
    desc_line(&mut s, "Managed By", m.managed_by);
    s.push_str("*--dxdds <3*\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn occ(
        machine: &str,
        vendor: Option<&str>,
        name: Option<&str>,
        version: Option<&str>,
        cve: Option<&str>,
    ) -> Occurrence {
        Occurrence {
            machine_id: machine.into(),
            vendor: vendor.map(Into::into),
            name: name.map(Into::into),
            version: version.map(Into::into),
            cve: cve.map(Into::into),
        }
    }

    // ---- timestamps

    #[test]
    fn parses_rfc3339_variable_precision() {
        let t = parse_source_ts("2026-07-10T03:30:05.445216Z").unwrap();
        assert_eq!(
            t,
            Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap() + Duration::microseconds(445216)
        );
        assert!(parse_source_ts("2026-07-10T03:30:05+02:00").is_some());
    }

    #[test]
    fn parses_space_separated_as_utc() {
        let t = parse_source_ts("2026-06-16 00:35:10").unwrap();
        assert_eq!(t, Utc.with_ymd_and_hms(2026, 6, 16, 0, 35, 10).unwrap());
    }

    #[test]
    fn rejects_garbage_ts() {
        assert!(parse_source_ts("not a date").is_none());
        assert!(parse_source_ts("").is_none());
        assert!(parse_source_ts("2026-13-99 99:99:99").is_none());
    }

    // ---- identity

    #[test]
    fn identity_case_insensitive_machine_and_cve() {
        let a = occ("ABC", Some("v"), Some("n"), Some("1"), Some("cve-2026-1"));
        let b = occ("abc", Some("v"), Some("n"), Some("1"), Some("CVE-2026-1"));
        assert_eq!(a.key(), b.key());
        assert!(a.key().starts_with("defender-xdr:v1:sha256:"));
    }

    #[test]
    fn identity_delimiter_safe() {
        let a = occ("m", Some("ab"), Some("c"), None, None);
        let b = occ("m", Some("a"), Some("bc"), None, None);
        assert_ne!(a.key(), b.key());
    }

    #[test]
    fn identity_defaults_and_distinct_occurrences() {
        let a = occ("m", None, None, None, None);
        let b = occ(
            "m",
            Some("UNKNOWN-VENDOR"),
            Some("UNKNOWN-SOFTWARE"),
            Some("UNKNOWN-VERSION"),
            Some("NO-CVE"),
        );
        assert_eq!(a.key(), b.key());
        // oracle 10: same CVE, two packages => two identities
        let p1 = occ(
            "m",
            Some("openssl"),
            Some("openssl"),
            Some("3.4.4"),
            Some("CVE-2026-1"),
        );
        let p2 = occ(
            "m",
            Some("curl"),
            Some("curl"),
            Some("8.0"),
            Some("CVE-2026-1"),
        );
        assert_ne!(p1.key(), p2.key());
    }

    // ---- sanitisation

    #[test]
    fn sanitize_basic_and_unicode() {
        assert_eq!(sanitize_hostname("host.domain.it", "m"), "host.domain.it");
        assert_eq!(sanitize_hostname("MY HOST!!", "m"), "MY-HOST");
        assert_eq!(
            sanitize_hostname("  espa\u{e7}os host  ", "m"),
            "espa-os-host"
        );
        assert_eq!(sanitize_hostname("--..weird..--", "m"), "weird");
    }

    #[test]
    fn sanitize_empty_deterministic_fallback() {
        let h1 = sanitize_hostname("", "machine-1");
        let h2 = sanitize_hostname("!!!", "machine-1");
        assert_eq!(h1, h2);
        assert!(h1.starts_with("device-"));
        assert_ne!(sanitize_hostname("", "machine-2"), h1);
    }

    #[test]
    fn sanitize_long_truncates_on_utf8_boundary() {
        let long = "h".repeat(300);
        let h = sanitize_hostname(&long, "m");
        assert!(h.len() <= ENDPOINT_HOST_MAX);
        assert!(h.ends_with(&machine_hash12("m")));
        // Any run of allowed chars exceeding the limit triggers truncation + hash suffix.
        let big = "a".repeat(300);
        let h2 = sanitize_hostname(&big, "m");
        assert!(h2.len() <= ENDPOINT_HOST_MAX);
        assert!(h2.ends_with(&machine_hash12("m")));
        assert!(std::str::from_utf8(h2.as_bytes()).is_ok());
    }

    #[test]
    fn truncate_utf8_never_panics() {
        let s = "a\u{e9}\u{4e2d}\u{1f680}";
        for i in 0..=s.len() {
            let t = truncate_utf8(s, i);
            assert!(t.len() <= i);
        }
        assert_eq!(truncate_utf8("abc", 10), "abc");
    }

    // ---- severity / exploit

    #[test]
    fn severity_mapping() {
        assert_eq!(normalise_severity(Some("High")), "High");
        assert_eq!(normalise_severity(Some(" high ")), "High");
        assert_eq!(normalise_severity(Some("Informational")), "Info");
        assert_eq!(normalise_severity(None), "Info");
        assert_eq!(numerical_severity("Critical"), "S0");
        assert_eq!(numerical_severity("High"), "S1");
        assert_eq!(numerical_severity("Medium"), "S2");
        assert_eq!(numerical_severity("Low"), "S3");
        assert_eq!(numerical_severity("Info"), "S4");
    }

    #[test]
    fn exploit_table() {
        assert_eq!(exploit_verified(Some(true), None), (true, false));
        assert_eq!(
            exploit_verified(Some(false), Some("NoExploit")),
            (false, false)
        );
        assert_eq!(
            exploit_verified(None, Some("Exploit Verified")),
            (true, false)
        );
        assert_eq!(
            exploit_verified(None, Some("SomethingWeird")),
            (false, true)
        );
        assert_eq!(exploit_verified(None, None), (false, false));
    }

    // ---- lifecycle (oracle 1-8)

    #[test]
    fn lifecycle_matrix() {
        use Action::*;
        use FindingState::*;
        use Status::*;
        assert_eq!(decide(New, Absent), Create); // 1
        assert_eq!(decide(Updated, Absent), Create); // 3
        assert_eq!(
            decide(
                New,
                Ordinary {
                    active: true,
                    mitigated: false
                }
            ),
            Refresh
        ); // 2
        assert_eq!(
            decide(
                Fixed,
                Ordinary {
                    active: true,
                    mitigated: false
                }
            ),
            Mitigate
        ); // 4
        assert_eq!(decide(Fixed, Absent), FixedAbsent); // 5
        assert_eq!(
            decide(
                New,
                Ordinary {
                    active: false,
                    mitigated: true
                }
            ),
            Reopen
        ); // 6
        assert_eq!(
            decide(
                Updated,
                Ordinary {
                    active: true,
                    mitigated: true
                }
            ),
            Reopen
        );
        assert_eq!(decide(New, Exceptioned), RefreshExceptioned); // 7
        assert_eq!(decide(Fixed, Exceptioned), Mitigate); // 8 (payload omits exception flags)
    }

    // ---- ordering / staleness (oracle 9, 12)

    #[test]
    fn stale_detection() {
        let t = |ts: i64, id: &str, st: &str| {
            (
                Utc.timestamp_opt(ts, 0).unwrap(),
                id.to_string(),
                st.to_string(),
            )
        };
        assert!(is_stale(&t(100, "a", "New"), &t(100, "a", "New")));
        assert!(is_stale(&t(99, "z", "New"), &t(100, "a", "New")));
        assert!(is_stale(&t(100, "a", "Fixed"), &t(100, "b", "New")));
        assert!(!is_stale(&t(101, "a", "New"), &t(100, "a", "New")));
    }

    #[test]
    fn rbac_pair_resolves_to_active() {
        let ts = Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap();
        let evs = vec![
            Event {
                key: "k".into(),
                ts,
                id: "1".into(),
                status: Status::Fixed,
                index: 0,
            },
            Event {
                key: "k".into(),
                ts,
                id: "2".into(),
                status: Status::New,
                index: 1,
            },
        ];
        let r = resolve_events(evs);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].status, Status::New);
        assert_eq!(r[0].event_index, 1);
        assert!(r[0].rbac_move);
    }

    #[test]
    fn deterministic_order_and_grouping() {
        let ts = Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap();
        let later = ts + Duration::seconds(1);
        let evs = vec![
            Event {
                key: "b".into(),
                ts: later,
                id: "9".into(),
                status: Status::Updated,
                index: 0,
            },
            Event {
                key: "a".into(),
                ts,
                id: "2".into(),
                status: Status::New,
                index: 1,
            },
            Event {
                key: "a".into(),
                ts,
                id: "1".into(),
                status: Status::New,
                index: 2,
            },
        ];
        let r = resolve_events(evs);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].tuple.1, "2"); // same (key,ts): highest event id wins
        assert_eq!(r[1].tuple.1, "9"); // global order by tuple
        assert!(!r[0].rbac_move);
    }

    // ---- cursor (oracle 18, 20)

    #[test]
    fn cursor_math() {
        let before = Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap();
        let ev = Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap() + Duration::milliseconds(444);
        let c = next_cursor(before, ev, 1);
        assert_eq!(c, Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 4).unwrap());
        assert_eq!(next_cursor(c, before, 1), c); // never backwards
    }

    #[test]
    fn lookback_clamp() {
        let now = Utc.with_ymd_and_hms(2026, 7, 10, 0, 0, 0).unwrap();
        let (since, clamped) = requested_since(now - Duration::hours(400), now, 336);
        assert!(clamped);
        assert_eq!(since, now - Duration::hours(336));
        let (s2, c2) = requested_since(now - Duration::hours(1), now, 336);
        assert!(!c2);
        assert_eq!(s2, now - Duration::hours(1));
    }

    // ---- machines (oracle 25-28)

    #[test]
    fn health_eligibility() {
        assert!(machine_eligible(None));
        assert!(machine_eligible(Some("Active")));
        assert!(machine_eligible(Some(" active ")));
        assert!(!machine_eligible(Some("Inactive")));
        assert!(!machine_eligible(Some("ImpairedCommunication")));
    }

    #[test]
    fn display_fallback_is_deterministic() {
        assert_eq!(display_name(None, "m1"), display_name(Some("  "), "m1"));
        assert!(display_name(None, "m1").starts_with("device-"));
        assert_eq!(display_name(Some("host.example"), "m1"), "host.example");
    }

    #[test]
    fn product_description_carries_new_fields_and_machine_link() {
        let m = MachineDesc {
            machine_id: "m-123",
            original_hostname: Some("host.example"),
            os_platform: Some("Windows11"),
            os_version: Some("10.0.19045"),
            os_architecture: Some("x64"),
            version: Some("10.0.19045.5555"),
            os_build: Some("19045.5555"),
            last_seen: Some("2026-07-10T00:00:00Z"),
            health_status: Some("Active"),
            onboarding_status: Some("Onboarded"),
            managed_by: Some("microsoftDefenderATP"),
        };
        let d = product_description("base", &m);
        assert!(d.contains(
            "MachineId: [m-123](https://security.microsoft.com/machines/v2/m-123/overview)\n"
        ));
        assert!(d.contains("OS Platform: Windows11\n"));
        assert!(d.contains("Version: 10.0.19045.5555\n"));
        assert!(d.contains("OS Build: 19045.5555\n"));
        assert!(d.contains("OS Version: 10.0.19045\n"));
        assert!(d.contains("Health Status: Active\n"));
        assert!(d.contains("Onboarding Status: Onboarded\n"));
        assert!(d.contains("Managed By: microsoftDefenderATP\n"));
    }

    #[test]
    fn ownership_marker_still_contains_raw_machine_id() {
        // ensure_product/lookup_or_create match on the marker substring; the raw
        // id must survive inside the markdown link.
        let marker = ownership_marker("m-123");
        assert!(marker.contains("m-123"));
        assert!(marker.starts_with("MachineId: ["));
    }

    #[test]
    fn mitigation_text_appends_update_url_link() {
        assert_eq!(
            mitigation_text(
                Some("KB500000"),
                Some("https://support.microsoft.com/kb/500000"),
                Some("openssl")
            )
            .unwrap(),
            "KB500000\n[Recommended security update](https://support.microsoft.com/kb/500000)"
        );
        // URL with vendor-guidance fallback; URL alone when no software either.
        assert_eq!(
            mitigation_text(None, Some("https://example/u"), Some("curl")).unwrap(),
            "Apply the vendor's security guidance for curl.\n[Recommended security update](https://example/u)"
        );
        assert_eq!(
            mitigation_text(None, Some("https://example/u"), None).unwrap(),
            "[Recommended security update](https://example/u)"
        );
        assert_eq!(mitigation_text(Some("KB1"), None, None).unwrap(), "KB1");
        assert!(mitigation_text(None, None, Some("  ")).is_none());
    }
}
