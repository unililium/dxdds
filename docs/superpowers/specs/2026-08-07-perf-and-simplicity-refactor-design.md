# Performance and simplicity refactor

## Goal

Cut the wall-clock time of a first (bootstrap) sync — observed ~8h for ~350 devices, dominated by per-row DefectDojo lookups in the baseline phase — and make the code more concise and readable. Behavior, SPEC oracles, and the DB schema are preserved; every summary line keeps its existing fields.

## Diagnosis (no logs available; structural)

Bootstrap runs the baseline phase over the full vulnerability export (~35k–70k rows for 350 devices). Per row it performs:

1. `resolve_remote_finding` → `find_findings` → `list_all` — a paged HTTP GET per row (even when it finds nothing),
2. then the `create_finding` POST.

≈50k rows × ~2 serial round-trips ≈ 100k HTTP calls ≈ 4–8h. The delta phase already fixed its equivalent cost in `2bcc1dc` (`FindingCache` + `find_findings_by_test`); the baseline phase was never migrated. This refactor is therefore both the simplicity fix and the performance fix: baseline adopts the same batched path, and machines then become embarrassingly parallel.

## Scope

All changes are in Rust source; no schema change, no new crates (one tokio feature flag added). Test suite and `cargo clippy --all-targets` must stay green. All oracle behaviors (cursor semantics, summaries, skip/invalid counting, idempotency) are preserved; the only observable changes are additive (phase durations in summaries) and the §10.3 log-hygiene fixes.

## Design

### 1. Unified occurrence pipeline (kills the per-row lookup)

Merge `apply_event` (delta) and the inline baseline match into one function:

```rust
async fn apply_occurrence(
    &self,
    row: &VulnRow,
    occ: &Occurrence,
    status: Status,                    // baseline: New; delta: rev.status
    event_ts: Option<DateTime<Utc>>,   // baseline: None; delta: Some(rev.tuple.0)
    tuple: Option<&EventTuple>,        // delta: Some(&rev.tuple) -> stale check; baseline: None
    machine: &MachineMapping,
    caches: &mut HashMap<i64, FindingCache>,
) -> Result<EventOutcome>
```

- Baseline passes `Status::New`; `decide(New, _)` can only yield Create/Refresh/Reopen/RefreshExceptioned, so the baseline "unexpected action" abort arm is dead and is deleted. Baseline counts `EventOutcome::Mitigated | FixedAbsent | Dedup` as unreachable (no-op arms, commented).
- Watermark collection stays in `delta_phase` (baseline never writes watermarks).
- Delete `resolve_remote_finding` entirely; baseline resolves through the same per-test `FindingCache` the delta uses. Cache updates on Create stay inside `apply_occurrence`.
- Effective change: bootstrap drops from ~2 round-trips per row to ~1 findings-fetch per machine + 1 POST/PATCH per row.

### 2. Bounded per-machine parallelism

Machines are independent and the shared `State` is already mutex-guarded, so all three phases parallelize safely with no new dependencies:

- Add `sync` to the tokio feature set (for `Semaphore`); use `tokio::task::JoinSet` + `tokio::sync::Semaphore` with a hard-coded concurrency cap (`const CONCURRENCY: usize = 8`).
- Make `App` cheaply clonable so each task owns its data: `State.conn` → `Arc<Mutex<Connection>>`, `DojoClient.locations_v3` → `Arc<AtomicBool>`, `DefenderClient.cache` → `Arc<Mutex<Option<CachedToken>>>`, derive `Clone` on the three types and `App`.
- **Assets phase:** machines are synced concurrently. The §7.4 deactivation sweep stays sequential after all machine tasks complete. On the first machine error the phase still fails (abort remaining tasks via `JoinSet` shutdown, return the error) — cursor/run semantics unchanged; partial progress is already reconciled on the next run.
- **Baseline phase:** group rows by `machine_id`; each machine task owns a local `caches` map and returns its outcome counts, merged into the summary after join. Row slice is shared immutably.
- **Delta phase:** group resolved events by `machine_id`; each task processes its events in tuple order (per-machine ordering and staleness preserved) with a local cache, returning `(counts, watermarks, max_ts)`; merged after join, then `commit_delta` runs exactly as today (single transaction). Watermark rows are keyed by occurrence, so completion order across machines is irrelevant.
- `sync_machine` and `apply_occurrence` signatures stay `&self`; the task closures move an `App` clone in.
- The existing token-cache mutex already prevents a refresh stampede under concurrency; see §6.

### 3. State access batching

- **Load machine mappings once per run:** add `State::machine_all()`; in `phases()`, after the assets phase, build `HashMap<String, MachineMapping>` keyed by lowercased `machine_id` (mirrors the current `COLLATE NOCASE` lookup) and pass it to baseline/delta instead of calling `machine_get` per event.
- **Batch eager finding writes:** add `State::finding_upsert_many(&[(key, occ, finding_id)])` executing in one transaction; each phase task buffers pending upserts and flushes at a threshold (256) and at phase end, before `commit_delta`. Crash exposure is bounded to the last buffered events, which the natural-key reconciliation already tolerates (§6.6). `finding_delete` (404 repair, rare) stays immediate.
- **WAL performance pragma:** set `synchronous = NORMAL` in `State::init`. In WAL mode this removes the per-commit fsync; the idempotency boundary (§6.6) makes the smaller crash window acceptable (last commits re-applied on the next run, never duplicated).

### 4. Stream page parsing

Replace `fetch_pages` returning `Vec<Value>` with a generic `fetch_pages<T: DeserializeOwned>` that parses each page's items as they arrive (running row index for error messages) and drops the intermediate JSON values. Halves peak memory on the baseline export; removes `parse_vuln_rows`.

### 5. Conciseness items

- `App::start`: extract the three identical `lookup_or_create` calls into `ensure_named(label, path, name)` (same client-side name-match closure shape).
- Constructors: `DefenderClient::new(http, &cfg)` and `DojoClient::new(http, &cfg)` read what they need from `Config`; drop the 10-arg call and its `#[allow(too_many_arguments)]`.
- `build_description`: replace its private `line` closure with the existing `domain::desc_line`.
- `Watermark`: hold `occ: Occurrence` + `tuple` instead of six flat fields; `commit_delta` reads through `occ`.
- `run_once`/`phases`/phase fns: `Arc<App>` is not required; the Clone approach in §2 keeps `&self` method signatures.

### 6. §10.3 log hygiene and concurrency fixes

- `fetch_delta`: drop `top_5_rows = ?rows…` from the `info!` log (raw rows incl. `diskPaths`/`registryPaths`); keep `total_rows`.
- `build_payload`: unknown-exploitability warning must not print the raw value (`{:?}`); log the message and counter only, matching the existing "raw value not logged" text.
- `cvss_score: Option<f64>`: add a tolerant `deserialize_with` accepting number, string, null, absent (same pattern as the `osBuild` fix).
- `State::open`: also chmod existing `-wal`/`-shm` siblings to 0o600 when present (they inherit umask otherwise). No new dependency.
- `DefenderClient::token()`: double-checked refresh — read the cache, release the mutex before the network call, re-acquire and re-check before storing. Cosmetic today, reduces lock hold time under the new concurrency.

### 7. Additive observability

Add elapsed-duration fields to the three phase summary lines (e.g. `duration_ms=`). Additive only; existing fields unchanged. Needed to measure the staging benchmark.

## Error handling and compatibility

- No DDL change; the DB remains drop-in compatible. All new state methods are additive.
- Summary lines keep every existing field (oracle parsers unaffected); `duration_ms` is appended.
- Parallel failure semantics match today: a phase error fails the run, cursor unchanged (oracle 17/56). Within a phase, the number of machines applied before an error can differ from the sequential run — acceptable and already reconciled by idempotency.
- The §3.5/§5.6 ambiguity aborts are preserved inside `FindingCache::resolve_key` and `lookup_or_create`.

## Verification

1. `cargo test` (54 existing + new tests: unified pipeline create/refresh/reopen/exceptioned/mitigate/dedup against the raw-TCP mock; cache reuse (one findings GET per test); page-stream parse; `machine_all` case-insensitivity; flush batching; `cvss_score` string/int tolerance; summary duration field presence).
2. `cargo clippy --all-targets` clean.
3. Staging benchmark: fresh local DB, `SYNC_INTERVAL_SECONDS=0`, against the staging DefectDojo holding prior dds data → expect a reconcile-heavy run (Refresh, no duplicate creates; verified by finding counts before/after). Then delete findings for a handful of machines' tests and re-run to exercise the Create path. Record per-phase durations and total wall time for comparison with the ~8h bootstrap.
4. Deploy/behaviour notes from the handoff still apply: excluded-machine sweep, `static_finding=false` at creation only.

## Out of scope

- Tightening `owned: |_| true` for engagement/test lookup (behaviour change in the ambiguous corner; tracked as a follow-up).
- `sync_run` retention cleanup (unbounded growth nit) — follow-up.
- DefectDojo-side performance and dedupe tuning.
