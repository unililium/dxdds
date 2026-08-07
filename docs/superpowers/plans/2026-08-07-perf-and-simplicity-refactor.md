# Performance and Simplicity Refactor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut bootstrap wall time from ~8h to ~20–40min for ~350 devices (by removing per-row DefectDojo lookups in the baseline phase and parallelizing per machine), while making the code more concise and readable. Behavior, SPEC oracles, and the DB schema are preserved.

**Architecture:** (1) Baseline adopts the delta phase's in-memory `FindingCache` batching via one unified `apply_occurrence` pipeline — removing ~50k HTTP lookups from bootstrap. (2) Machines are processed concurrently (tokio `JoinSet` + `Semaphore`, cap 8) in all three phases after making `App`/`State`/clients cloneable via internal `Arc`s. (3) State access is batched (machine mappings loaded once per run, eager finding writes flushed in transactions, `synchronous=NORMAL`). (4) Conciseness items (shared helpers, constructors from `Config`, `desc_line` reuse) and §10.3 log-hygiene fixes.

**Tech Stack:** Rust edition 2021, tokio (add `sync` feature only — no new crates), reqwest, rusqlite, serde_json, tracing.

**Design doc:** `docs/superpowers/specs/2026-08-07-perf-and-simplicity-refactor-design.md` (committed `91a7685`).

## Global Constraints

- No new dependencies. Add `sync` to tokio features in `Cargo.toml` (Task 13) — nothing else.
- `cargo test` stays green (54 existing tests, growing as tasks add tests); `cargo clippy --all-targets` stays clean; `cargo fmt` is run before every commit (repo is rustfmt-formatted).
- No DDL change — the DB stays drop-in compatible. All new `State` methods are additive.
- Log hygiene (SPEC §10.3): never log raw Defender rows, `diskPaths`, `registryPaths`, raw device/event IDs. Per-row logs use `domain::source_hash12`/`machine_hash12`.
- Cursor semantics unchanged: watermarks + cursor commit atomically in `commit_delta`; a failed phase leaves the cursor unchanged (oracles 17, 56). Watermarks are delta-only.
- Summary lines keep every existing field; Task 14 appends an additive `duration_ms=` field and updates SPEC §10.2 examples to match.
- Ambiguity aborts (§3.5, §5.6 step 5) and the §6.6 idempotency boundary are unchanged.

---

### Task 1: Tolerant `cvss_score` deserializer

**Files:**
- Modify: `src/defender.rs` (VulnRow struct + new deserializer near `opt_string_or_int`)
- Test: `src/defender.rs` tests module

**Interfaces:**
- Consumes: nothing new.
- Produces: `fn opt_f64<'de, D>(d: D) -> std::result::Result<Option<f64>, D::Error> where D: serde::Deserializer<'de>` — used by Task 3's `build_description` CVSS line (unchanged call site).

- [ ] **Step 1: Write the failing test** (append to defender.rs tests)

```rust
#[test]
fn cvss_accepts_number_string_and_absent() {
    let row: VulnRow = serde_json::from_value(serde_json::json!({
        "deviceId": "m-1", "cvssScore": 7.5
    })).unwrap();
    assert_eq!(row.cvss_score, Some(7.5));
    let row: VulnRow = serde_json::from_value(serde_json::json!({
        "deviceId": "m-1", "cvssScore": "8.1"
    })).unwrap();
    assert_eq!(row.cvss_score, Some(8.1));
    let row: VulnRow = serde_json::from_value(serde_json::json!({
        "deviceId": "m-1", "cvssScore": 8
    })).unwrap();
    assert_eq!(row.cvss_score, Some(8.0));
    let row: VulnRow = serde_json::from_value(serde_json::json!({ "deviceId": "m-1" })).unwrap();
    assert_eq!(row.cvss_score, None);
}
```

- [ ] **Step 2: Run it to verify it fails** — `cargo test cvss_accepts` → FAIL (string case deserializes as None).

- [ ] **Step 3: Implement** — add `opt_f64` next to `opt_string_or_int`:

```rust
/// DTO tolerance: `cvssScore` may arrive as a number or a string across tenants.
fn opt_f64<'de, D>(d: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    })
}
```

Change `pub cvss_score: Option<f64>` to `#[serde(default, deserialize_with = "opt_f64")] pub cvss_score: Option<f64>`.

- [ ] **Step 4: Run tests to verify pass** — `cargo test` (all green, 55 total).
- [ ] **Step 5: Commit** — `cargo fmt` then `git add src/defender.rs && git commit -m "fix: tolerate string or numeric cvssScore from Defender (was dropping CVSS line)"`.

---

### Task 2: Page-streaming parse in Defender client

**Files:**
- Modify: `src/defender.rs` (`fetch_pages`, `fetch_machines`, `fetch_baseline`, `fetch_delta`; delete `parse_vuln_rows`)
- Test: `src/defender.rs` tests module

**Interfaces:**
- Consumes: nothing new.
- Produces: `async fn fetch_pages<T: serde::de::DeserializeOwned>(&self, first_url: String, row_word: &'static str) -> Result<Vec<T>>` and pure `fn parse_rows<T: serde::de::DeserializeOwned>(rows: &[Value], start: usize, row_word: &str) -> Result<Vec<T>>` (error messages: `"{row_word} row {start+i}: {e}"`). `fetch_machines` → `Vec<Machine>`, `fetch_baseline`/`fetch_delta` → `Vec<VulnRow>`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn parse_rows_reports_global_row_index() {
    let rows: Vec<Value> = serde_json::from_str(r#"[{"id":"a"},{"id":123}]"#).unwrap();
    let err = parse_rows::<Machine>(&rows, 5, "machine").unwrap_err();
    assert!(err.to_string().contains("machine row 6"), "got: {err}");
}
```

- [ ] **Step 2: Run it to verify it fails** — `cargo test parse_rows_reports` → FAIL (function not defined).

- [ ] **Step 3: Implement** — make `fetch_pages` generic; parse each page's `value` items into `T` with a running offset:

```rust
fn parse_rows<T: serde::de::DeserializeOwned>(rows: &[Value], start: usize, row_word: &str) -> Result<Vec<T>> {
    rows.iter().enumerate()
        .map(|(i, v)| serde_json::from_value(v.clone())
            .map_err(|e| SyncError::Defender(format!("{row_word} row {}: {e}", start + i))))
        .collect()
}
```

Inside `fetch_pages`, replace the per-page extension with:

```rust
let before = out.len();
if let Some(items) = v.get("value").and_then(Value::as_array) {
    out.extend(parse_rows::<T>(items, before, row_word)?);
}
```

(keep the debug! page log; `before` is both the global row offset and the page row count). Update the three callers:

```rust
self.fetch_pages(format!("{}/api/machines?$top={}&$filter=isExcluded%20eq%20false", ...), "machine").await
self.fetch_pages(format!("{}/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={}", ...), "vulnerability").await
self.fetch_pages(format!("{}/api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime={}&pageSize={}", ...), "vulnerability").await
```

and delete `parse_vuln_rows`. Note `serde_json::from_value(v.clone())` — `fetch_pages` currently stores owned `Value`s in `out`; the per-page parse avoids keeping *all* pages' `Value`s alive at once (that is the memory win).

- [ ] **Step 4: Run tests to verify pass** — `cargo test` (all green). Existing `machine_parses_*` tests unchanged.
- [ ] **Step 5: Commit** — `cargo fmt` then `git commit -am "perf: parse Defender pages as they arrive (halves baseline peak memory)"`.

---

### Task 3: §10.3 log-hygiene fixes

**Files:**
- Modify: `src/defender.rs` (`fetch_delta` info log), `src/sync.rs` (`build_payload` warn)

- [ ] **Step 1: Remove the raw-row log** — in `fetch_delta`, delete the `top_5_rows = ?rows.iter().take(5).collect::<Vec<_>>(),` argument from the `info!` (keep `total_rows`).
- [ ] **Step 2: Stop logging the raw exploitability value** — in `build_payload`, change:

```rust
warn!("unknown exploitabilityLevel value observed {:?} (counter incremented; raw value not logged)", row.exploitability_level);
```

to:

```rust
warn!("unknown exploitabilityLevel value observed (counter incremented; raw value not logged)");
```

- [ ] **Step 3: Verify** — `cargo test` green, `cargo clippy --all-targets` clean (the message no longer contradicts itself; SPEC §10.3 satisfied).
- [ ] **Step 4: Commit** — `git commit -am "fix: honour §10.3 log hygiene (no raw delta rows, no raw exploitability value)"`.

---

### Task 4: `Watermark` holds an `Occurrence`

**Files:**
- Modify: `src/state.rs` (`Watermark` struct, `commit_delta`), `src/sync.rs` (`delta_phase` watermark construction)
- Test: `src/state.rs` tests (`wm` helper)

**Interfaces:**
- Produces: `pub struct Watermark { pub occ: Occurrence, pub tuple: EventTuple }`.

- [ ] **Step 1: Update the failing test helper** — in state.rs tests, `wm` becomes:

```rust
fn wm(key: &str, machine: &str, h: u32) -> Watermark {
    Watermark {
        occ: Occurrence { machine_id: machine.into(), vendor: None, name: Some("openssl".into()), version: None, cve: None },
        tuple: (ts(h), format!("ev-{h}"), "New".into()),
    }
}
```

(the existing `cursor_commit_and_watermarks_atomic` test compiles only after the struct change — that is the red step).

- [ ] **Step 2: Run tests — verify compile failure** — `cargo test` → fails to compile (`Watermark` fields changed).
- [ ] **Step 3: Implement** — in state.rs:

```rust
pub struct Watermark {
    pub occ: Occurrence,
    pub tuple: EventTuple,
}
```

In `commit_delta`, replace the `w.key, w.machine_id, w.vendor, w.name, w.version, w.cve` params with `w.occ.key(), w.occ.machine_id, w.occ.vendor, w.occ.name, w.occ.version, w.occ.cve`. In sync.rs `delta_phase`, replace the 7-field watermark literal with `watermarks.push(Watermark { occ: occ.clone(), tuple: rev.tuple.clone() });`.

- [ ] **Step 4: Run tests to verify pass** — `cargo test` green.
- [ ] **Step 5: Commit** — `cargo fmt` then `git commit -am "refactor: Watermark holds Occurrence instead of six flat fields"`.

---

### Task 5: `build_description` reuses `domain::desc_line`

**Files:**
- Modify: `src/sync.rs` (`build_description`)
- Test: `src/sync.rs` tests (existing description tests must pass unchanged — output identical)

- [ ] **Step 1: Implement** — delete the private `line` closure and replace each `line(label, value)` call with `domain::desc_line(&mut s, label, value.as_deref())`. The values built via `format!` (Device/Software/CVE lines) keep their `Some(format!(...))` construction; `Source` becomes `Some("Microsoft Defender XDR".into())` as today. Keep the `path_text` closure (joins `Vec<String>` — `desc_line` takes a single `Option<&str>`).
- [ ] **Step 2: Verify** — `cargo test description` → the three existing description tests (`description_includes_raw_evidence_and_links_cve`, `description_omits_absent_evidence_and_links`) pass with byte-identical output. Full `cargo test` green.
- [ ] **Step 3: Commit** — `cargo fmt` then `git commit -am "refactor: build_description reuses domain::desc_line"`.

---

### Task 6: `ensure_named` helper in `App::start`

**Files:**
- Modify: `src/sync.rs` (`App::start`, new helper in `impl App`)

**Interfaces:**
- Produces: `async fn ensure_named(&self, label: &str, path: &str, name: &str) -> Result<i64>`.

- [ ] **Step 1: Implement** — add the helper:

```rust
/// Reference entities (product type / test type / environment) are matched by
/// name client-side because DRF ignores unknown filter params (§3.2).
async fn ensure_named(&self, label: &str, path: &str, name: &str) -> Result<i64> {
    let n = name.to_string();
    self.dojo
        .lookup_or_create(
            label,
            path,
            &[("name", n.clone())],
            &json!({ "name": n.clone() }),
            move |v| {
                v.get("name")
                    .and_then(Value::as_str)
                    .map(|s| s == n)
                    .unwrap_or(false)
            },
        )
        .await
}
```

- [ ] **Step 2: Replace the three call sites** in `App::start`:

```rust
let product_type_id = self.ensure_named("product type", "product_types/", &cfg.product_type_name).await?;
let test_type_id = self.ensure_named("test type", "test_types/", &cfg.test_type_name).await?;
let environment_id = self.ensure_named("environment", "development_environments/", &cfg.environment_name).await?;
```

Delete the three closure blocks (the `pt_name`/`tt_name`/`env_name` locals go away). `cfg` is moved into `App` at the end — keep the borrows of `cfg.field` before the move (same as today).

- [ ] **Step 3: Verify** — `cargo test` green, `cargo clippy --all-targets` clean.
- [ ] **Step 4: Commit** — `cargo fmt` then `git commit -am "refactor: one ensure_named helper replaces three identical lookup_or_create closures"`.

---

### Task 7: Client constructors take `&Config`

**Files:**
- Modify: `src/defender.rs`, `src/defectdojo.rs`, `src/sync.rs` (`App::start`)
- Test: `src/defectdojo.rs` mock test (`create_finding_posts_without_repeating_the_completed_lookup`)

**Interfaces:**
- Produces: `DefenderClient::new(http: Client, cfg: &Config) -> Self` and `DojoClient::new(http: Client, cfg: &Config) -> Self`.

- [ ] **Step 1: Implement DefenderClient::new** — replace the 10-arg constructor body to read from `cfg`: `api` = `cfg.defender_api_url.clone()`, `token_url` = format with `cfg.defender_tenant_id`, `client_id` = `cfg.defender_client_id.clone()`, `secret` = `cfg.defender_client_secret.clone()`, `scope` = `cfg.defender_scope.clone()`, `max_attempts` = `cfg.http_max_attempts`, `max_pages` = `cfg.max_pages`, `machine_page_size` = `cfg.machine_page_size`, `vuln_page_size` = `cfg.vuln_page_size`. Drop the `#[allow(clippy::too_many_arguments)]`.
- [ ] **Step 2: Implement DojoClient::new** — `base` = `cfg.dd_url.clone()`, `token` = `cfg.dd_api_token.clone()`, `max_attempts` = `cfg.http_max_attempts`, `max_pages` = `cfg.max_pages`.
- [ ] **Step 3: Update call sites** — in `App::start`:

```rust
let defender = DefenderClient::new(http.clone(), &cfg);
...
let dojo = defectdojo::DojoClient::new(http, &cfg);
```

- [ ] **Step 4: Update the mock test** — replace the manual `DojoClient::new(reqwest::Client::new(), base, SecretString::new("token".into()), 1, 10)` with a `Config` built from a map:

```rust
use crate::config::Config;
use std::collections::HashMap;
let mut vars: HashMap<String, String> = HashMap::new();
vars.insert("DEFENDER_TENANT_ID".into(), "t".into());
vars.insert("DEFENDER_CLIENT_ID".into(), "c".into());
vars.insert("DEFENDER_CLIENT_SECRET".into(), "s".into());
vars.insert("DD_URL".into(), format!("http://{addr}"));
vars.insert("DD_API_TOKEN".into(), "token".into());
let cfg = Config::from_map(&vars).unwrap();
let client = DojoClient::new(reqwest::Client::new(), &cfg);
```

- [ ] **Step 5: Verify** — `cargo test` green, `cargo clippy --all-targets` clean.
- [ ] **Step 6: Commit** — `cargo fmt` then `git commit -am "refactor: client constructors take &Config (drops 10-arg DefenderClient::new)"`.

---

### Task 8: Batched eager finding writes (`finding_upsert_many` + `PendingFindings`)

**Files:**
- Modify: `src/state.rs` (new method), `src/sync.rs` (new `PendingFindings` struct)
- Test: `src/state.rs` tests

**Interfaces:**
- Produces:
  - `pub fn finding_upsert_many(&self, entries: &[(String, Occurrence, Option<i64>)]) -> Result<()>` — one transaction, `ON CONFLICT ... finding_id = COALESCE(?7, finding_mapping.finding_id)` (identical to `finding_upsert` semantics).
  - `struct PendingFindings { entries: Vec<(String, Occurrence, Option<i64>)> }` with `fn push(&mut self, key: String, occ: &Occurrence, id: Option<i64>)`, `fn is_full(&self) -> bool` (len ≥ 256), `fn flush(&mut self, state: &State) -> Result<()>` (no-op when empty). Used by Task 9.

- [ ] **Step 1: Write the failing test** (state.rs)

```rust
#[test]
fn batched_upsert_many_preserves_coalesce_semantics() {
    let s = State::open_in_memory().unwrap();
    let occ = |mid: &str| Occurrence { machine_id: mid.into(), vendor: None, name: Some("n".into()), version: None, cve: None };
    s.machine_upsert(&machine("m1", Some("snap1"), None)).unwrap();
    let occ1 = occ("m1");
    s.finding_upsert_many(&[("k1".into(), occ1.clone(), Some(77))]).unwrap();
    assert_eq!(s.finding_get("k1").unwrap().unwrap().finding_id, Some(77));
    // A later batch with None must not clobber the stored id (COALESCE).
    s.finding_upsert_many(&[("k1".into(), occ1.clone(), None), ("k2".into(), occ("m1"), Some(88))]).unwrap();
    assert_eq!(s.finding_get("k1").unwrap().unwrap().finding_id, Some(77));
    assert_eq!(s.finding_get("k2").unwrap().unwrap().finding_id, Some(88));
}
```

- [ ] **Step 2: Run it to verify it fails** — `cargo test batched_upsert_many` → FAIL (method not found).
- [ ] **Step 3: Implement** — `finding_upsert_many` as one transaction (copy the `finding_upsert` SQL, parametrized per entry, `updated_at = rfc3339_utc(Utc::now())` per entry). Add `PendingFindings` in sync.rs (near the other small structs) with the methods above; `flush` calls `state.finding_upsert_many(&self.entries)`.
- [ ] **Step 4: Run tests to verify pass** — `cargo test` green.
- [ ] **Step 5: Commit** — `cargo fmt` then `git commit -am "perf: batched eager finding writes (one transaction per flush, §6.6 preserved)"`.

---

### Task 9: Unified occurrence pipeline (baseline adopts the cache)

**Files:**
- Modify: `src/sync.rs` (`apply_event` → `apply_occurrence`; `baseline_phase` rewrite; delete `resolve_remote_finding`; `delta_phase` call site; `resolve_remote_batched` gains `pending`)
- Test: `src/sync.rs` tests (new mock-based tests)

**Interfaces:**
- Produces:
  - `async fn apply_occurrence(&self, row: &VulnRow, occ: &Occurrence, status: Status, event_ts: Option<DateTime<Utc>>, tuple: Option<&EventTuple>, machine: &MachineMapping, caches: &mut HashMap<i64, FindingCache>, pending: &mut PendingFindings) -> Result<EventOutcome>`
  - `async fn resolve_remote_batched(&self, occ: &Occurrence, cache: &FindingCache, pending: &mut PendingFindings) -> Result<Option<RemoteFinding>>` (same logic; `finding_upsert` calls become `pending.push(key.clone(), occ, id)`).
  - Baseline behavior: `Status::New`, `event_ts=None`, `tuple=None` (no stale check, no Dedup); `Mitigated | FixedAbsent | Dedup` outcomes are unreachable no-op arms in baseline.

- [ ] **Step 1: Write the failing tests** — a scripted mock Dojo + `test_app` helper. In sync.rs tests:

```rust
/// Scripted mock: responds in order to each accepted connection.
/// Returns (base_url, request log of "METHOD path" lines).
fn spawn_scripted_dojo(script: Vec<(&'static str, &'static str)>) -> (url::Url, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for (method_path, body) in script {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = [0; 8192];
            let n = stream.read(&mut req).unwrap();
            let head = String::from_utf8_lossy(&req[..n]);
            let line = head.split("\r\n").next().unwrap_or("").to_string();
            log2.lock().unwrap().push(line);
            let (status, payload) = if line.starts_with("POST ") {
                ("201 Created", body)
            } else {
                ("200 OK", body)
            };
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", payload.len(), payload).unwrap();
        }
    });
    (url::Url::parse(&format!("http://{addr}")).unwrap(), log)
}

fn test_app(dojo_base: &url::Url) -> App {
    use crate::config::Config;
    use std::collections::HashMap;
    let mut vars: HashMap<String, String> = HashMap::new();
    vars.insert("DEFENDER_TENANT_ID".into(), "t".into());
    vars.insert("DEFENDER_CLIENT_ID".into(), "c".into());
    vars.insert("DEFENDER_CLIENT_SECRET".into(), "s".into());
    vars.insert("DD_URL".into(), dojo_base.as_str().into());
    vars.insert("DD_API_TOKEN".into(), "token".into());
    let cfg = Config::from_map(&vars).unwrap();
    let state = State::open_in_memory().unwrap();
    let http = reqwest::Client::new();
    App {
        defender: DefenderClient::new(http.clone(), &cfg),
        dojo: DojoClient::new(http, &cfg),
        cfg,
        state,
        product_type_id: 1,
        test_type_id: 3,
        environment_id: 1,
    }
}
```

> Note: `App.state` is `pub`, so tests use `app.state` directly — no second handle and no `Clone` needed until Task 12.

- [ ] **Step 2: Run — verify the new tests fail** — `cargo test apply_occurrence` → FAIL (function not found).

- [ ] **Step 3: Implement** — rename `apply_event` → `apply_occurrence` with the new signature. Body changes:

```rust
let stored = self.state.finding_get(&occ.key())?;
if let (Some(t), Some(w)) = (tuple, stored.as_ref().and_then(|m| m.last_event.as_ref())) {
    if domain::is_stale(t, w) {
        return Ok(EventOutcome::Dedup);
    }
}
```

(all other bodies unchanged; `build_payload(..., event_ts)` uses the new param; the two `self.state.finding_upsert(...)` calls become `pending.push(payload.key.clone(), occ, Some(id))` / `pending.push(key.clone(), occ, Some(f.id))`). Rewrite `baseline_phase`:

```rust
let rows = self.defender.fetch_baseline().await?;
let mut s = BaselineSummary::default();
let mut caches: HashMap<i64, FindingCache> = HashMap::new();
let mut pending = PendingFindings::default();
for row in &rows {
    let occ = row.occurrence().ok_or_else(|| SyncError::Abort("baseline row missing deviceId".into()))?;
    let machine = match self.resolve_machine(&occ.machine_id, inventory)? {
        MachineResolution::Mapped(mm) => mm,
        MachineResolution::Skip(reason) => { s.skipped += 1; debug!(...); continue; }
    };
    let outcome = self.apply_occurrence(row, &occ, Status::New, None, None, &machine, &mut caches, &mut pending).await?;
    match outcome {
        EventOutcome::Created => s.created += 1,
        EventOutcome::Refreshed => s.refreshed += 1,
        EventOutcome::Reopened => s.reopened += 1,
        // Mitigated/FixedAbsent/Dedup are unreachable with Status::New and no tuple.
        _ => {}
    }
    s.processed += 1;
}
pending.flush(&self.state)?;
Ok(s)
```

Delete `resolve_remote_finding`. In `delta_phase`, replace the `apply_event(...)` call with `apply_occurrence(row, &occ, rev.status, Some(rev.tuple.0), Some(&rev.tuple), &machine, &mut caches, &mut pending).await?` (create `pending` before the loop, `pending.flush(&self.state)?` before `commit_delta`). Fix the `test_app` helper per the note.

- [ ] **Step 4: Add the outcome tests** (using `test_app` + `spawn_scripted_dojo`):

```rust
#[tokio::test]
async fn apply_occurrence_creates_then_refreshes_via_cache() {
    // Script: GET findings/ (cache build, empty) + POST findings/ (create),
    // then GET findings/ (cache build) + PATCH findings/77/ (refresh).
    let (base, log) = spawn_scripted_dojo(vec![
        ("GET /api/v2/findings/?limit=100&test=1", r#"{"results":[],"next":null}"#),
        ("POST /api/v2/findings/", r#"{"id":77}"#),
        ("GET /api/v2/findings/?limit=100&test=1", r#"{"results":[{"id":77,"test":1,"unique_id_from_tool":"k1","active":true,"is_mitigated":false,"false_p":false,"out_of_scope":false,"risk_accepted":false}],"next":null}"#),
        ("PATCH /api/v2/findings/77/", "{}"),
    ]);
    let (app, state) = test_app(&base);
    let mm = mm("m1");
    let row: VulnRow = serde_json::from_value(serde_json::json!({"deviceId":"m1","softwareName":"openssl","status":"New","eventTimestamp":"2026-07-10T03:30:05Z","id":"ev1"})).unwrap();
    let occ = row.occurrence().unwrap();
    let key = occ.key();
    let mut caches = HashMap::new();
    let mut pending = PendingFindings::default();
    let o1 = app.apply_occurrence(&row, &occ, Status::New, Some(Utc::now()), None, &mm, &mut caches, &mut pending).await.unwrap();
    assert_eq!(o1, EventOutcome::Created);
    pending.flush(&app.state).unwrap();
    assert_eq!(state.finding_get(&key).unwrap().unwrap().finding_id, Some(77));
    let o2 = app.apply_occurrence(&row, &occ, Status::New, Some(Utc::now()), None, &mm, &mut caches, &mut pending).await.unwrap();
    assert_eq!(o2, EventOutcome::Refreshed);
    let reqs = log.lock().unwrap();
    assert_eq!(reqs.iter().filter(|l| l.starts_with("GET ")).count(), 2); // one cache build per test
}
```

```rust
#[tokio::test]
async fn apply_occurrence_dedups_stale_without_http() {
    let (base, log) = spawn_scripted_dojo(vec![]);
    let (app, _state) = test_app(&base);
    let mm = mm("m1");
    let row: VulnRow = serde_json::from_value(serde_json::json!({"deviceId":"m1","softwareName":"openssl","status":"New","eventTimestamp":"2026-07-10T03:30:05Z","id":"ev1"})).unwrap();
    let occ = row.occurrence().unwrap();
    let ts = chrono::Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 6).unwrap();
    let tuple = (ts, "ev1".into(), "New".into());
    let mut caches = HashMap::new();
    let mut pending = PendingFindings::default();
    let o = app.apply_occurrence(&row, &occ, Status::New, Some(ts), Some(&tuple), &mm, &mut caches, &mut pending).await.unwrap();
    assert_eq!(o, EventOutcome::Dedup);
    assert!(log.lock().unwrap().is_empty(), "no HTTP calls expected for a stale event");
}
```

(seed `last_event` via `app.state.commit_delta(None, Utc::now(), &[Watermark { occ: occ.clone(), tuple: (ts + chrono::Duration::seconds(1), "ev0".into(), "New".into()) }])` before calling `apply_occurrence`, so the event tuple is stale.)

- [ ] **Step 5: Run tests to verify pass** — `cargo test` green (baseline now goes through the cache path; existing tests unaffected).
- [ ] **Step 6: Commit** — `cargo fmt` then `git commit -am "perf: baseline adopts batched FindingCache via unified apply_occurrence (drops per-row lookups)"`.

---

### Task 10: Load machine mappings once per run

**Files:**
- Modify: `src/state.rs` (`machine_all`), `src/sync.rs` (`phases`, `resolve_machine`, `baseline_phase`, `delta_phase`)
- Test: `src/state.rs` tests

**Interfaces:**
- Produces: `pub fn machine_all(&self) -> Result<Vec<MachineMapping>>`; in sync.rs, `fn resolve_machine(&self, device_id: &str, inventory: &HashSet<String>, mappings: &HashMap<String, MachineMapping>) -> MachineResolution` (no longer `Result`, no DB access); `baseline_phase`/`delta_phase` gain `mappings: &HashMap<String, MachineMapping>`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn machine_all_returns_all_mappings() {
    let s = State::open_in_memory().unwrap();
    s.machine_upsert(&machine("m1", Some("snap1"), None)).unwrap();
    s.machine_upsert(&machine("M2", Some("snap1"), None)).unwrap();
    let all = s.machine_all().unwrap();
    assert_eq!(all.len(), 2);
    // Lowercased keys give case-insensitive lookup (mirrors COLLATE NOCASE).
    let map: HashMap<String, _> = all.into_iter().map(|m| (m.machine_id.to_lowercase(), m)).collect();
    assert!(map.contains_key("m1"));
    assert!(map.contains_key("m2"));
}
```

- [ ] **Step 2: Run to verify it fails** — `cargo test machine_all` → FAIL.
- [ ] **Step 3: Implement** — `machine_all` (same column list + `row_to_machine` as `machine_get`, no WHERE). In `phases()`, after the assets phase succeeds:

```rust
let mappings: HashMap<String, MachineMapping> = self.state.machine_all()?.into_iter()
    .map(|mm| (mm.machine_id.to_lowercase(), mm))
    .collect();
```

Pass `&mappings` into `baseline_phase` and `delta_guarded`/`delta_phase`. Change `resolve_machine`:

```rust
fn resolve_machine(&self, device_id: &str, inventory: &HashSet<String>, mappings: &HashMap<String, MachineMapping>) -> MachineResolution {
    decide_resolution(mappings.get(&device_id.to_lowercase()).cloned(), inventory.contains(&device_id.to_lowercase()))
}
```

(update call sites: no `?` needed anymore).

- [ ] **Step 4: Run tests to verify pass** — `cargo test` green.
- [ ] **Step 5: Commit** — `cargo fmt` then `git commit -am "perf: load machine mappings once per run instead of per event"`.

---

### Task 11: `synchronous=NORMAL` and WAL/SHM permissions

**Files:**
- Modify: `src/state.rs` (`init`, `open`)

- [ ] **Step 1: Implement** — in `init`, after `busy_timeout`:

```rust
conn.pragma_update(None, "synchronous", "NORMAL")?;
```

In `open`, extract a helper and chmod existing siblings:

```rust
#[cfg(unix)]
fn chmod_0600(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}
```

```rust
#[cfg(unix)]
{
    chmod_0600(path);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let wal = std::path::PathBuf::from(wal);
    if wal.exists() { chmod_0600(&wal); }
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");
    let shm = std::path::PathBuf::from(shm);
    if shm.exists() { chmod_0600(&shm); }
}
```

- [ ] **Step 2: Verify** — `cargo test` green (WAL pragma is not asserted by tests; verified in the staging run via `sqlite3 defender_dojo_sync.sqlite "PRAGMA synchronous;"` → expect `1`).
- [ ] **Step 3: Commit** — `cargo fmt` then `git commit -am "perf+fix: synchronous=NORMAL in WAL; chmod -wal/-shm siblings to 0600"`.

---

### Task 12: Make `App`/`State`/clients cloneable

**Files:**
- Modify: `src/state.rs` (`State`), `src/defectdojo.rs` (`DojoClient`), `src/defender.rs` (`DefenderClient`), `src/sync.rs` (`App`), `src/defender.rs` (`Machine: Clone`)

- [ ] **Step 1: Implement** —
  - `State { conn: Arc<Mutex<Connection>> }`, `#[derive(Clone)]`; `init` wraps `Arc::new(conn)`. All existing `.lock().expect(...)` call sites keep compiling via `Arc` deref.
  - `DojoClient { locations_v3: Arc<AtomicBool> }`, `#[derive(Clone)]`; constructor stores `Arc::new(AtomicBool::new(false))`.
  - `DefenderClient { cache: Arc<Mutex<Option<CachedToken>>> }`, `#[derive(Clone)]`; constructor stores `Arc::new(Mutex::new(None))`. The `*self.cache.lock().await = None` in `get_json` still works via deref.
  - `Machine`: add `Clone` to the derive list.
  - `App`: `#[derive(Clone)]`.
- [ ] **Step 2: Verify** — `cargo test` green, `cargo clippy --all-targets` clean. Update `test_app` in sync.rs tests to actually `state.clone()` (it now works).
- [ ] **Step 3: Commit** — `cargo fmt` then `git commit -am "refactor: App/State/clients are cheaply cloneable (Arc-shared internals) for parallelism"`.

---

### Task 13: Bounded per-machine parallelism

**Files:**
- Modify: `Cargo.toml` (tokio `sync` feature), `src/sync.rs` (`assets_phase`, `baseline_phase`, `delta_phase`, new grouping helpers, `DeltaSummary::merge`/`BaselineSummary::merge`)
- Test: `src/sync.rs` tests (grouping helper)

**Interfaces:**
- Produces: `fn partition_resolved_events(resolved: Vec<ResolvedEvent>, rows: &[VulnRow]) -> Result<Vec<(String, Vec<ResolvedEvent>)>>` — groups by lowercased machine id (from `rows[rev.event_index].occurrence()`), deterministic order (sort groups by machine id), per-group order preserved. `const CONCURRENCY: usize = 8;`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn partition_groups_events_by_machine_preserving_order() {
    let row = |mid: &str| {
        serde_json::from_value::<VulnRow>(serde_json::json!({ "deviceId": mid })).unwrap()
    };
    let rows = vec![row("B"), row("a"), row("B")];
    let ts = chrono::Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap();
    let resolved = vec![
        ResolvedEvent { event_index: 0, status: Status::New, rbac_move: false, tuple: (ts, "1".into(), "New".into()) },
        ResolvedEvent { event_index: 1, status: Status::New, rbac_move: false, tuple: (ts, "2".into(), "New".into()) },
        ResolvedEvent { event_index: 2, status: Status::New, rbac_move: false, tuple: (ts, "3".into(), "New".into()) },
    ];
    let groups = partition_resolved_events(resolved, &rows).unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].0, "a"); // sorted by machine id
    assert_eq!(groups[0].1.len(), 1);
    assert_eq!(groups[1].0, "b");
    assert_eq!(groups[1].1.iter().map(|r| r.event_index).collect::<Vec<_>>(), vec![0, 2]); // order preserved
}
```

- [ ] **Step 2: Run to verify it fails** — `cargo test partition_groups` → FAIL.
- [ ] **Step 3: Implement** — Cargo.toml: `tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal", "time", "sync"] }`. Add the helper + `CONCURRENCY`. Rewrite the three phases:

**assets_phase** — keep the pure counting/filter loop; collect eligible machines; spawn:

```rust
let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
let mut tasks = tokio::task::JoinSet::new();
for m in eligible_machines {
    let app = self.clone();
    let sem = sem.clone();
    let run_id = run_id.to_string();
    tasks.spawn(async move {
        let _permit = sem.acquire().await.expect("semaphore closed");
        app.sync_machine(&m, &run_id).await
    });
}
let mut first_err = None;
while let Some(res) = tasks.join_next().await {
    match res {
        Ok(Ok(())) => s.synced += 1,
        Ok(Err(e)) => { if first_err.is_none() { first_err = Some(e); tasks.abort_all(); } }
        Err(e) => { if first_err.is_none() { first_err = Some(SyncError::Abort(format!("machine task panicked: {e}"))); tasks.abort_all(); } }
    }
}
if let Some(e) = first_err { return Err(e); }
```

(the §7.4 deactivation sweep stays after this, unchanged).

**baseline_phase** — after fetching rows, group indices by machine (aborting on missing deviceId as today), spawn one task per group with `Arc<Vec<VulnRow>>` + local `caches`/`pending`, each returning a `BaselineSummary` (local counts); merge after join; flush per task before returning. `BaselineSummary` gets `#[derive(Default, Clone, Copy)]` + `fn merge(&mut self, o: BaselineSummary)`. First error → abort remaining (same pattern as assets).

**delta_phase** — `partition_resolved_events(resolved, &rows)`; `Arc<Vec<VulnRow>>`; per task: local caches/pending, iterate its events in order, push watermarks, track local `max_ts`; flush; return `(DeltaSummary, Vec<Watermark>, Option<DateTime<Utc>>)`. After join: merge summaries, concat + sort watermarks by tuple, fold max_ts, then `commit_delta` as today. `DeltaSummary` gets `#[derive(Default, Clone, Copy)]` + `fn merge`. The `invalid` counter is set before splitting (unchanged).

- [ ] **Step 4: Run tests to verify pass** — `cargo test` green; `cargo clippy --all-targets` clean.
- [ ] **Step 5: Commit** — `cargo fmt` then `git commit -am "perf: process machines concurrently in all phases (JoinSet + semaphore, cap 8)"`.

---

### Task 14: Phase durations in summaries (+ SPEC §10.2 examples)

**Files:**
- Modify: `src/sync.rs` (three summary `info!` lines), `SPEC.md` (§10.2 examples)

- [ ] **Step 1: Implement** — in `phases()`/`delta_guarded`, capture `let t0 = std::time::Instant::now();` at each phase start and append `duration_ms = t0.elapsed().as_millis()` to the three `run summary:` `info!` lines (assets, baseline, delta, and the failed-phase error lines get `duration_ms` too where the timer is in scope).
- [ ] **Step 2: Update SPEC §10.2** — append `duration_ms=...` to the three example summary lines and add one sentence: "Every summary carries an additive `duration_ms` field (elapsed wall time of the phase)." This is an additive, non-normative-field change.
- [ ] **Step 3: Verify** — `cargo test` green (no test asserts summary text; the oracle-format line keeps all existing fields).
- [ ] **Step 4: Commit** — `git commit -am "feat: phase duration in run summaries; SPEC §10.2 examples updated (additive)"` (add SPEC.md explicitly).

---

### Task 15: Full verification

- [ ] **Step 1: Test suite** — `cargo test` → all pass (expect ~62).
- [ ] **Step 2: Lints + format** — `cargo clippy --all-targets` clean; `cargo fmt --check` clean.
- [ ] **Step 3: Confirm constraints** — `git diff --stat` touches only the expected files (no DDL in any migration, no new dependency besides tokio `sync`); grep the diff for `top_5_rows` / raw `{:?}` of `exploitability_level` to confirm Task 3 landed.
- [ ] **Step 4: Benchmark instructions** — staging run: fresh DB, `SYNC_INTERVAL_SECONDS=0`, against the staging DefectDojo holding prior dds data → expect a reconcile-heavy run (Refresh, no duplicate creates). Then delete findings for a handful of machines' tests and re-run to exercise the Create path. Record per-phase `duration_ms` and total wall time vs the ~8h bootstrap.
- [ ] **Step 5: Final commit if anything remains** — any stragglers (fmt only) in one `chore:` commit.
