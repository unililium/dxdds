# Delta Resilience and Finding-Lookup Batching Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop one malformed Defender delta row from stalling the sync cursor, and cut the delta phase's DefectDojo traffic from O(events × pages) to O(machines × pages).

**Architecture:** Two independent fixes in `src/sync.rs` plus one additive method in `src/defectdojo.rs`. (1) `validate_event` stops returning an aborting error; a new pure `collect_events` skips and counts malformed rows, and the delta summary gains an `invalid=` counter. This changes the **normative spec** (SPEC.md §5.1, §5.2, §8.1, oracle 16, §10.2/§10.4), so Task 0 is the spec amendment and must be accepted before Task 1 lands. (2) The delta phase fetches each machine's (test's) full Finding set **once** into an in-memory `FindingCache` (keyed by occurrence key and finding id), and `apply_event` resolves remote findings from that cache instead of per-event `find_findings`/`get_finding` calls; the §5.6 404-repair path keeps a single targeted GET.

**Tech Stack:** Rust (edition 2021), tokio, reqwest, rusqlite, serde_json. No new dependencies.

## Global Constraints

- No new dependencies. `cargo clippy --all-targets` must stay clean; `cargo test` must stay green (currently 41 tests).
- Log hygiene (SPEC.md §10.3): never log raw Defender rows, `diskPaths`, `registryPaths`, device IDs, or event IDs. Per-row logs use `domain::source_hash12`/`machine_hash12` for device/event identifiers, or row index + reason only.
- The occurrence identity (`Occurrence::key`) and the ambiguous-lookup abort (SPEC.md §5.6 step 5, §3.5) are unchanged: >1 match for a `(test, key)` pair still aborts as ambiguous.
- Cursor semantics unchanged: the cursor and all watermarks still commit atomically in one transaction; a failed phase leaves the cursor unchanged (oracles 17, 56).
- Per-row errors MUST NOT be silently swallowed: every skipped row is counted and logged with safe values (amended §8.1).
- `resolve_remote_finding` (single-shot, used by the baseline phase) keeps its current behavior; only the delta path is batched.

---

### Task 0: Amend SPEC.md — malformed delta rows skip instead of abort

> ⚠️ **GATE — normative contract change.** SPEC.md is the normative contract (README: "See `SPEC.md` for the normative contract"). This task changes required behavior, not just wording. It should only be executed after the user/owner accepts the deviation rationale: Defender is an external, volatile API; a single row with an unexpected status string or null timestamp currently aborts the whole delta and stalls the cursor until a code release. Skipping + counting converts a hard outage into a visible counter.

**Files:**
- Modify: `SPEC.md` (sections §5.1, §5.2, §8.1, oracle 16, §10.2 example, §10.4 metrics)

**Interfaces:**
- Consumes: nothing (documentation only).
- Produces: amended normative text that Task 1's implementation must satisfy.

- [ ] **Step 1: Amend §5.1**

Find:

```markdown
Missing or unknown status MUST abort Delta and leave the cursor unchanged.
```

Replace with:

```markdown
Missing or unknown status MUST skip the row, increment the invalid-row counter,
and leave the cursor unchanged for that row. The run MUST NOT abort on such rows.
```

- [ ] **Step 2: Amend §5.2**

After the "Every delta event MUST have:" list, add:

```markdown
A Delta row failing any of these checks MUST be skipped and counted as invalid;
it MUST NOT abort the run. The invalid-row count is reported in the run summary
(§10.2) and MUST NOT advance the cursor. Each skipped row MUST be logged with
safe values only (§10.3).
```

- [ ] **Step 3: Amend §8.1**

Find:

```markdown
Baseline or Delta MUST abort on:

- missing/unknown delta status;
- missing/invalid delta event timestamp or event ID;
- invalid occurrence identity;
```

Replace with:

```markdown
Baseline or Delta MUST abort on:

- invalid occurrence identity in a Baseline row;
```

And, after the abort list (immediately before "Per-row errors MUST NOT be swallowed."), change that sentence to:

```markdown
Per-row errors MUST NOT be silently swallowed: malformed Delta rows are skipped
and counted per §5.2 (never aborting), while every other per-row error must be
surfaced, counted, and logged with safe values.
```

- [ ] **Step 4: Amend oracle 16**

Find:

```markdown
16. Missing event ID aborts and leaves cursor unchanged.
```

Replace with:

```markdown
16. Missing event ID is skipped and counted; the cursor is unchanged.
```

- [ ] **Step 5: Amend §10.2 summary example**

Find:

```markdown
run summary: phase=delta processed=42 created=5 refreshed=10 reopened=2 mitigated=3 fixed_absent=1 deduplicated=21 failed=0 cursor_before=... cursor_after=...
```

Replace with (add `invalid=` after `deduplicated=`):

```markdown
run summary: phase=delta processed=42 created=5 refreshed=10 reopened=2 mitigated=3 fixed_absent=1 deduplicated=21 invalid=0 failed=0 cursor_before=... cursor_after=...
```

- [ ] **Step 6: Amend §10.4 metrics**

Add one line to the recommended counters list:

```text
events_invalid_total
```

- [ ] **Step 7: Verify and commit**

```bash
cd /mnt/c/Users/lin/Documents/Work/dds
rg -n "abort Delta and leave the cursor unchanged|Missing event ID aborts" SPEC.md
```

Expected: no matches (all replaced). Then:

```bash
git add SPEC.md
git commit -m "spec: malformed delta rows skip and count instead of aborting"
```

---

### Task 1: Skip and count malformed delta rows (delta phase)

**Files:**
- Modify: `src/sync.rs` — `DeltaSummary` (add `invalid`), `delta_guarded` summary line + skip warning, `delta_phase` (replace the `validate_event` loop), `validate_event` (new signature), new `SkipRow` + `collect_events`.
- Test: `src/sync.rs` `#[cfg(test)] mod tests`.

**Interfaces:**
- Consumes: Task 0 spec text; existing `domain::source_hash12(&str) -> String`, `domain::Status::parse`, `domain::parse_source_ts`, `domain::Event { key, ts, id, status, index }`, `VulnRow` fields.
- Produces: `fn collect_events(rows: &[VulnRow]) -> (Vec<Event>, u64)` (pure, testable — Task 1 and later code both use it). `validate_event` is now `std::result::Result<Event, SkipRow>` and no longer references `SyncError::Abort`.

- [ ] **Step 1: Write the failing tests**

Append to `src/sync.rs` `mod tests`:

```rust
#[test]
fn validate_event_rejects_each_malformed_case() {
    let row = |device: Option<&str>, id: Option<&str>, ts: Option<&str>, status: Option<&str>| {
        serde_json::from_value::<VulnRow>(serde_json::json!({
            "deviceId": device,
            "id": id,
            "eventTimestamp": ts,
            "status": status,
            "softwareName": "openssl",
        }))
        .unwrap()
    };
    let valid = row(Some("m-1"), Some("ev-1"), Some("2026-07-10T03:30:05Z"), Some("New"));
    let e = validate_event(&valid, 0).expect("valid row parses");
    assert_eq!(e.key, valid.occurrence().unwrap().key());
    assert_eq!(e.index, 0);

    let cases: Vec<(&str, VulnRow)> = vec![
        ("missing deviceId", row(None, Some("ev-1"), Some("2026-07-10T03:30:05Z"), Some("New"))),
        ("missing event id", row(Some("m-1"), None, Some("2026-07-10T03:30:05Z"), Some("New"))),
        ("missing/invalid eventTimestamp", row(Some("m-1"), Some("ev-1"), Some("not-a-date"), Some("New"))),
        ("missing/unknown status", row(Some("m-1"), Some("ev-1"), Some("2026-07-10T03:30:05Z"), Some("Exploded"))),
    ];
    for (reason, r) in cases {
        let err = validate_event(&r, 1).expect_err("must be rejected");
        assert_eq!(err.reason, reason, "wrong reason for {reason}");
    }
}

#[test]
fn collect_events_skips_and_counts_malformed() {
    let mk = |device: &str, id: &str, ts: &str, status: &str| {
        serde_json::from_value::<VulnRow>(serde_json::json!({
            "deviceId": device, "id": id, "eventTimestamp": ts, "status": status,
        }))
        .unwrap()
    };
    let rows = vec![
        mk("m-1", "ev-1", "2026-07-10T03:30:05Z", "New"),
        mk("m-1", "ev-2", "2026-07-10T03:30:06Z", "Bogus"),   // bad status
        mk("m-2", "ev-3", "garbage", "Fixed"),                // bad ts
        mk("",      "ev-4", "2026-07-10T03:30:07Z", "New"),   // empty deviceId
    ];
    let (events, invalid) = collect_events(&rows);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "ev-1");
    assert_eq!(invalid, 3);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib validate_event_rejects_each_malformed_case collect_events_skips_and_counts_malformed`
Expected: FAIL — `validate_event` still returns `Result<Event>` (no `SkipRow`), `collect_events` does not exist.

- [ ] **Step 3: Implement `SkipRow`, `validate_event`, `collect_events`**

Replace the existing `validate_event` (currently at `src/sync.rs:883`, signature `fn validate_event(row: &VulnRow, index: usize) -> Result<Event>`) with:

```rust
/// Reason + hashed device for a malformed delta row. Carries only safe values.
struct SkipRow {
    reason: &'static str,
    device_hash: Option<String>,
}

/// §5.2 (amended): a row failing any event check is skipped, never an abort.
fn validate_event(row: &VulnRow, index: usize) -> std::result::Result<Event, SkipRow> {
    let Some(occ) = row.occurrence() else {
        return Err(SkipRow { reason: "missing deviceId", device_hash: None });
    };
    let hash = Some(domain::source_hash12(&occ.machine_id));
    let Some(id) = row.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(SkipRow { reason: "missing event id", device_hash: hash });
    };
    let Some(ts) = row.event_timestamp.as_deref().and_then(domain::parse_source_ts) else {
        return Err(SkipRow { reason: "missing/invalid eventTimestamp", device_hash: hash });
    };
    let Some(status) = row.status.as_deref().and_then(domain::Status::parse) else {
        return Err(SkipRow { reason: "missing/unknown status", device_hash: hash });
    };
    Ok(Event {
        key: occ.key(),
        ts,
        id: id.to_string(),
        status,
        index,
    })
}

/// Partition delta rows into valid events and a count of malformed ones.
/// Each skipped row is logged at debug with a hashed device id (§10.3);
/// the aggregate is reported via the run summary (`invalid=` counter).
fn collect_events(rows: &[VulnRow]) -> (Vec<Event>, u64) {
    let mut events = Vec::with_capacity(rows.len());
    let mut invalid = 0u64;
    for (i, row) in rows.iter().enumerate() {
        match validate_event(row, i) {
            Ok(e) => events.push(e),
            Err(sk) => {
                invalid += 1;
                debug!(
                    phase = "delta",
                    row = i,
                    reason = sk.reason,
                    device = ?sk.device_hash,
                    "delta row skipped: malformed event"
                );
            }
        }
    }
    (events, invalid)
}
```

- [ ] **Step 4: Wire into `delta_phase` and the summary**

In `delta_phase`, replace:

```rust
let mut events = Vec::with_capacity(rows.len());
for (i, row) in rows.iter().enumerate() {
    events.push(validate_event(row, i)?);
}
let resolved = domain::resolve_events(events);
```

with:

```rust
let (events, invalid_rows) = collect_events(&rows);
let resolved = domain::resolve_events(events);
```

Add `invalid: u64` to `struct DeltaSummary` (next to `skipped`). In `delta_phase`, after `let mut s = DeltaSummary::default();` add `s.invalid = invalid_rows;`.

In `delta_guarded`, extend the success summary line — find:

```rust
"run summary: phase=delta processed={} created={} refreshed={} reopened={} mitigated={} fixed_absent={} deduplicated={} rbac_moves={} skipped={} failed=0 cursor_before={} cursor_after={}",
s.processed, s.created, s.refreshed, s.reopened, s.mitigated, s.fixed_absent, s.deduplicated, s.rbac_moves, s.skipped,
```

Replace with:

```rust
"run summary: phase=delta processed={} created={} refreshed={} reopened={} mitigated={} fixed_absent={} deduplicated={} rbac_moves={} skipped={} invalid={} failed=0 cursor_before={} cursor_after={}",
s.processed, s.created, s.refreshed, s.reopened, s.mitigated, s.fixed_absent, s.deduplicated, s.rbac_moves, s.skipped, s.invalid,
```

And widen the post-summary warning — find:

```rust
if s.skipped > 0 {
    warn!(skipped = s.skipped, "delta skipped rows for devices outside the active set or unresolvable (hashed ids at debug level)");
}
```

Replace with:

```rust
if s.skipped > 0 || s.invalid > 0 {
    warn!(skipped = s.skipped, invalid = s.invalid, "delta skipped rows (unresolvable devices and/or malformed events; hashed ids at debug level)");
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `cargo test`
Expected: PASS — 43 tests (41 existing + 2 new). Also run `cargo clippy --all-targets` — must stay clean.

- [ ] **Step 6: Commit**

```bash
git add src/sync.rs
git commit -m "feat: skip and count malformed delta rows instead of aborting"
```

---

### Task 2: Batch remote-Finding resolution per machine in the delta phase

**Files:**
- Modify: `src/defectdojo.rs` — `RemoteFinding` (add `key` field), `from_value`, new `find_findings_by_test`.
- Modify: `src/sync.rs` — new `FindingCache`, new `resolve_remote_batched`, `apply_event` signature + cache wiring, `delta_phase` passes the cache map.
- Test: `src/sync.rs` `#[cfg(test)] mod tests` (pure cache tests + a mock-HTTP test following the existing `create_finding_posts_without_repeating_the_completed_lookup` precedent in `src/defectdojo.rs`).

**Interfaces:**
- Consumes: Task 1's `collect_events`; existing `DojoClient::list_all`, `DojoClient::get_finding`, `State::finding_get/finding_upsert/finding_delete`, `RemoteFinding { id, active, mitigated, exceptioned }`.
- Produces: `DojoClient::find_findings_by_test(test_id: i64) -> Result<Vec<RemoteFinding>>`; `FindingCache::from_findings(Vec<RemoteFinding>) -> FindingCache`; `FindingCache::resolve_key(&self, key: &str) -> Result<Option<&RemoteFinding>>`; `App::resolve_remote_batched(&self, machine: &MachineMapping, occ: &Occurrence, cache: &FindingCache) -> Result<Option<RemoteFinding>>`; `apply_event(..., caches: &mut HashMap<i64, FindingCache>) -> Result<EventOutcome>`.

- [ ] **Step 1: Write the failing tests**

Append to `src/sync.rs` `mod tests`:

```rust
#[test]
fn finding_cache_resolves_by_key_and_id() {
    use crate::defectdojo::RemoteFinding;
    let f = |id: i64, key: Option<&str>| RemoteFinding { id, active: true, mitigated: false, exceptioned: false, key: key.map(String::from) };
    let cache = FindingCache::from_findings(vec![f(1, Some("k1")), f(2, Some("k2")), f(3, None)]);
    assert_eq!(cache.resolve_key("k1").unwrap().unwrap().id, 1);
    assert!(cache.resolve_key("k3").unwrap().is_none()); // absent key
    assert!(cache.resolve_key("k0").unwrap().is_none());
    assert_eq!(cache.by_id.get(&3).unwrap().id, 3);      // keyless finding still id-resolvable
}

#[test]
fn finding_cache_ambiguous_key_aborts() {
    use crate::defectdojo::RemoteFinding;
    let f = |id: i64| RemoteFinding { id, active: true, mitigated: false, exceptioned: false, key: Some("dup".into()) };
    let cache = FindingCache::from_findings(vec![f(1), f(2)]);
    assert!(matches!(cache.resolve_key("dup"), Err(SyncError::Abort(_))));
}
```

The mock-HTTP test (mirrors the `TcpListener` pattern already in `src/defectdojo.rs` tests). It exercises both new behaviors: one list fetch for many events, and the §5.6 repair path (stored id 555 missing from the snapshot → single 404 GET → mapping dropped → re-resolved from the cache to id 99):

```rust
#[tokio::test]
async fn batched_resolver_fetches_test_findings_once_and_repairs_stale_ids() {
    use crate::defectdojo::{DojoClient, RemoteFinding};
    use secrecy::SecretString;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use url::Url;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hits);
    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 8192];
            let size = stream.read(&mut request).unwrap();
            let req = String::from_utf8_lossy(&request[..size]);
            let method = req.split_whitespace().next().unwrap().to_string();
            let path = req.split_whitespace().nth(1).unwrap().to_string();
            seen.lock().unwrap().push(format!("{method} {path}"));
            let (status, body) = if path.starts_with("/api/v2/findings/555/") {
                // §5.6 repair: the stored id is gone server-side.
                ("404 Not Found", r#"{"detail":"Not found."}"#)
            } else if path.starts_with("/api/v2/findings/?") {
                // findings/?test=7 list: two findings, k1 and k-stale.
                ("200 OK", r#"{"results":[{"id":1,"test":7,"unique_id_from_tool":"k1","active":true,"is_mitigated":false,"false_p":false,"out_of_scope":false,"risk_accepted":false},{"id":99,"test":7,"unique_id_from_tool":"k-stale","active":true,"is_mitigated":false,"false_p":false,"out_of_scope":false,"risk_accepted":false}],"next":null}"#)
            } else {
                panic!("unexpected request: {method} {path}");
            };
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        }
    });

    let base = Url::parse(&format!("http://{addr}")).unwrap();
    let dojo = DojoClient::new(reqwest::Client::new(), base, SecretString::new("token".into()), 1, 10);
    let state = State::open_in_memory().unwrap();
    let app = App {
        cfg: Config::from_map(&[
            ("DEFENDER_TENANT_ID", "t"), ("DEFENDER_CLIENT_ID", "c"),
            ("DEFENDER_CLIENT_SECRET", "s"), ("DD_URL", "https://dojo.example"),
            ("DD_API_TOKEN", "tok"),
        ].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap(),
        state,
        defender: unimplemented!(), // never awaited in this test
        dojo,
        product_type_id: 1,
        test_type_id: 1,
        environment_id: 1,
    };
    let machine = MachineMapping { machine_id: "m-1".into(), product_id: 1, engagement_id: 1, test_id: 7, endpoint_id: None, original_hostname: None, sanitised_hostname: "h".into(), os_platform: None, os_version: None, snapshot: None, deactivated_at: None };
    let occ = |key: &str| Occurrence { machine_id: "m-1".into(), vendor: None, name: Some("openssl".into()), version: None, cve: None };
    app.state.machine_upsert(&machine).unwrap();
    let stale_occ = occ("k-stale");
    // Stored id 555 is NOT in the snapshot: forces the §5.6 repair GET.
    app.state.finding_upsert("k-stale", &stale_occ, Some(555)).unwrap();

    let cache = FindingCache::from_findings(app.dojo.find_findings_by_test(7).await.unwrap());

    // Repair path: 404 for 555 -> mapping dropped -> re-resolved from cache to 99.
    let r1 = app.resolve_remote_batched(&machine, &stale_occ, &cache).await.unwrap();
    assert_eq!(r1.unwrap().id, 99);
    assert_eq!(app.state.finding_get("k-stale").unwrap().unwrap().finding_id, Some(99));
    // Cache hit for an unresolvable-by-id key: no network call at all.
    let r2 = app.resolve_remote_batched(&machine, &occ("k1"), &cache).await.unwrap();
    assert_eq!(r2.unwrap().id, 1);

    server.join().unwrap();
    let calls = hits.lock().unwrap();
    // Exactly one list fetch for two resolutions, plus exactly one repair GET.
    assert_eq!(calls.iter().filter(|c| c.contains("findings/?")).count(), 1, "list should be fetched once: {calls:?}");
    assert_eq!(calls.iter().filter(|c| c.contains("/findings/555/")).count(), 1, "exactly one repair GET: {calls:?}");
}
```

Note on the test harness: `App.defender` is dead weight here; if `DefenderClient` construction proves awkward in the test module, keep the existing `DefenderClient::new` call with a dummy URL instead of `unimplemented!()` — the field is never awaited in this test. Do not use `App::start` (it performs live network checks). The server panics on any unexpected request, so the call-count assertions double as a protocol check.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib finding_cache_resolves_by_key_and_id finding_cache_ambiguous_key_aborts batched_resolver_fetches_test_findings_once_and_repairs_stale_ids`
Expected: FAIL — `RemoteFinding.key`, `find_findings_by_test`, `FindingCache`, `resolve_remote_batched` do not exist.

- [ ] **Step 3: Add `key` to `RemoteFinding` and `find_findings_by_test`**

In `src/defectdojo.rs`, extend the struct:

```rust
#[derive(Debug, Clone)]
pub struct RemoteFinding {
    pub id: i64,
    pub active: bool,
    pub mitigated: bool,
    pub exceptioned: bool,
    /// unique_id_from_tool, when the API provides it (natural-key matching).
    pub key: Option<String>,
}
```

In `RemoteFinding::from_value`, populate it:

```rust
let key = v.get("unique_id_from_tool").and_then(Value::as_str).map(str::to_string);
```

and add it to the struct literal. Update the two existing test literals in `src/defectdojo.rs` (`payload(...)` is unaffected; `from_value` is the only constructor).

Add the batch method next to `find_findings`:

```rust
/// All Findings for one Test. Re-scoped client-side on the test id because
/// server-side filters are best-effort (§3.2). Caller matches keys in memory.
pub async fn find_findings_by_test(&self, test_id: i64) -> Result<Vec<RemoteFinding>> {
    let rows = self.list_all("findings/", &[("test", test_id.to_string())]).await?;
    rows.iter()
        .filter(|v| v.get("test").and_then(Value::as_i64) == Some(test_id))
        .map(RemoteFinding::from_value)
        .collect()
}
```

- [ ] **Step 4: Implement `FindingCache` and `resolve_remote_batched`**

In `src/sync.rs`, first extend the import line `use std::collections::HashSet;` to `use std::collections::{HashMap, HashSet};` (`HashMap` is used by `FindingCache` and `delta_phase`). Then, next to `resolve_remote_finding`, add:

```rust
/// In-memory snapshot of one Test's Findings, keyed both ways. Built once per
/// machine per delta run; the delta phase resolves remote Findings from here
/// instead of one `find_findings`/`get_finding` round trip per event.
struct FindingCache {
    by_key: HashMap<String, Vec<RemoteFinding>>,
    by_id: HashMap<i64, RemoteFinding>,
}

impl FindingCache {
    fn from_findings(fs: Vec<RemoteFinding>) -> Self {
        let mut by_key: HashMap<String, Vec<RemoteFinding>> = HashMap::new();
        let mut by_id = HashMap::new();
        for f in fs {
            if let Some(k) = &f.key {
                by_key.entry(k.clone()).or_default().push(f.clone());
            }
            by_id.insert(f.id, f);
        }
        FindingCache { by_key, by_id }
    }

    /// Natural-key lookup preserving the ambiguous-match abort (§5.6 step 5).
    fn resolve_key(&self, key: &str) -> Result<Option<&RemoteFinding>> {
        match self.by_key.get(key).map(Vec::as_slice) {
            None | Some([]) => Ok(None),
            Some([f]) => Ok(Some(f)),
            Some(_) => Err(SyncError::Abort(format!(
                "ambiguous finding lookup for key"
            ))),
        }
    }
}
```

Add the batched resolver next to `resolve_remote_finding`:

```rust
/// Batched variant of §5.6 used by the delta phase: consult the per-test
/// snapshot first; only a stored id missing from the snapshot issues a single
/// GET (404 ⇒ repair per §5.6, otherwise the finding simply postdates the
/// snapshot).
async fn resolve_remote_batched(
    &self,
    machine: &MachineMapping,
    occ: &Occurrence,
    cache: &FindingCache,
) -> Result<Option<RemoteFinding>> {
    let key = occ.key();
    let stored = self.state.finding_get(&key)?;
    if let Some(fid) = stored.as_ref().and_then(|m| m.finding_id) {
        if let Some(f) = cache.by_id.get(&fid) {
            return Ok(Some(f.clone()));
        }
        match self.dojo.get_finding(fid).await {
            Ok(f) => return Ok(Some(f)),
            Err(SyncError::NotFound(_)) => self.state.finding_delete(&key)?,
            Err(e) => return Err(e),
        }
    }
    match cache.resolve_key(&key)? {
        Some(f) => {
            self.state.finding_upsert(&key, occ, Some(f.id))?;
            Ok(Some(f.clone()))
        }
        None => Ok(None),
    }
}
```

- [ ] **Step 5: Wire the cache through `delta_phase` → `apply_event`**

In `delta_phase`, before the `for rev in &resolved` loop, add:

```rust
// §3.4 batching: one Findings fetch per machine (test), matched in memory.
let mut caches: HashMap<i64, FindingCache> = HashMap::new();
```

Change the `apply_event` call inside the loop to pass `&mut caches`:

```rust
let outcome = self.apply_event(row, &occ, &machine, rev, now, &mut caches).await?;
```

Change `apply_event`'s signature to:

```rust
async fn apply_event(
    &self,
    row: &VulnRow,
    occ: &Occurrence,
    machine: &MachineMapping,
    rev: &ResolvedEvent,
    now: DateTime<Utc>,
    caches: &mut HashMap<i64, FindingCache>,
) -> Result<EventOutcome> {
```

Keep the staleness check as the first statement (unchanged — stale/dedup events must not trigger a fetch). Immediately after it, before `build_payload`, add the lazy per-machine fetch:

```rust
// One paginated fetch per machine; subsequent events hit the in-memory cache.
if !caches.contains_key(&machine.test_id) {
    let fs = self.dojo.find_findings_by_test(machine.test_id).await?;
    caches.insert(machine.test_id, FindingCache::from_findings(fs));
}
let cache = caches.get(&machine.test_id).expect("inserted just above");
```

Replace the `resolve_remote_finding(machine, occ).await?` call inside `apply_event` with:

```rust
let remote = self.resolve_remote_batched(machine, occ, cache).await?;
```

Replace the existing `Action::Create` arm in `apply_event` (currently `create_finding` + `self.state.finding_upsert(&payload.key, occ, Some(id))?;` + `Ok(EventOutcome::Created)`) with this full version — the created finding is added to the cache so a sibling event for the same key in the same run resolves without a network call:

```rust
Action::Create => {
    let id = self
        .dojo
        .create_finding(
            machine.test_id,
            &payload.key,
            &defectdojo::create_body(&payload),
        )
        .await?;
    if let Some(c) = caches.get_mut(&machine.test_id) {
        let rf = RemoteFinding {
            id,
            active: true,
            mitigated: false,
            exceptioned: false,
            key: Some(payload.key.clone()),
        };
        c.by_id.insert(id, rf.clone());
        c.by_key.entry(payload.key.clone()).or_default().push(rf);
    }
    self.state.finding_upsert(&payload.key, occ, Some(id))?;
    Ok(EventOutcome::Created)
}
```

(Note: `caches.get_mut` after the earlier `cache` binding is safe — the `cache` borrow ends before the match. If the borrow checker complains anyway, bind `cache` inside each arm's usage instead of at the top. Prefer the top-level binding; only fall back if rustc requires it.)

- [ ] **Step 6: Run tests to verify they pass**

Run: `cargo test`
Expected: PASS — 45 tests (43 from Task 1 + 2 pure cache tests + 1 mock-HTTP test). The mock test must log exactly one list fetch and zero repair GETs. Then `cargo clippy --all-targets` — must stay clean.

- [ ] **Step 7: Commit**

```bash
git add src/defectdojo.rs src/sync.rs
git commit -m "perf: batch remote finding resolution per machine in delta phase"
```

---

## Self-Review

**Spec coverage (Task 1 / #4):** §5.1 status skip ✓ (Task 0 step 1), §5.2 per-row skip policy ✓ (Task 0 step 2, Task 1 step 3), §8.1 abort list + no-swallow ✓ (Task 0 step 3), oracle 16 ✓ (Task 0 step 4), §10.2 summary format ✓ (Task 0 step 5 + Task 1 step 4), §10.4 metric ✓ (Task 0 step 6). Behavior: malformed rows never abort, always counted + logged with safe values, cursor unchanged on all-invalid runs (empty delta path §6.4 already covers it), baseline abort on invalid occurrence identity preserved.

**Spec coverage (Task 2 / #3):** §3.4 pagination safety preserved (list_all + page cap unchanged), §3.2 client-side re-scoping preserved (test-id filter in `find_findings_by_test`), §5.6 repair semantics preserved (stored-id 404 → delete mapping → natural-key re-resolve; the only added path is "id present in snapshot" which is a pure cache hit), ambiguous abort preserved (`resolve_key` >1 → Abort), §10.3 log hygiene preserved (no new raw-value logging; `cache_for` logs nothing). Behavior: O(machines × pages) instead of O(events × pages); baseline path untouched.

**Placeholder scan:** No TBD/TODO. All code steps contain full implementations. The one conditional is the `cache` borrow-binding note in Task 2 step 5, which gives both the preferred shape and the concrete fallback.

**Type consistency:** `SkipRow { reason: &'static str, device_hash: Option<String> }` used identically in Task 1 steps 1/3. `FindingCache { by_key: HashMap<String, Vec<RemoteFinding>>, by_id: HashMap<i64, RemoteFinding> }`, `resolve_key(&self, key: &str) -> Result<Option<&RemoteFinding>>`, `find_findings_by_test(test_id: i64) -> Result<Vec<RemoteFinding>>`, `resolve_remote_batched(&self, machine: &MachineMapping, occ: &Occurrence, cache: &FindingCache) -> Result<Option<RemoteFinding>>`, and `apply_event(..., caches: &mut HashMap<i64, FindingCache>) -> Result<EventOutcome>` match across Task 2 steps 1/3/4/5. `RemoteFinding.key: Option<String>` is set in `from_value` and used by `FindingCache::from_findings`; the existing `finding_matches` path is untouched. New `DeltaSummary.invalid: u64` is set in `delta_phase` and printed in `delta_guarded` (Task 1 steps 4). The `remote_state`/`decide` flow is unchanged.
