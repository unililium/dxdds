//! Run orchestration: assets/baseline/delta phases, machine provisioning,
//! occurrence → Finding reconciliation, deterministic summaries.

use chrono::{DateTime, Duration, Utc};
use reqwest::Client;
use serde_json::json;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::config::Config;
use crate::defectdojo::{self, value_id, DojoClient, FindingPayload, RemoteFinding};
use crate::defender::{DefenderClient, Machine, VulnRow};
use crate::domain::{self, Action, Event, EventTuple, FindingState, Occurrence, ResolvedEvent, Status};
use crate::error::{safe_code, Result, SyncError};
use crate::state::{MachineMapping, State, Watermark};
use crate::sla::{self, SlaConfig};

#[derive(Clone)]
pub struct App {
    pub cfg: Config,
    pub state: State,
    pub defender: DefenderClient,
    pub dojo: defectdojo::DojoClient,
    product_type_id: i64,
    test_type_id: i64,
    environment_id: i64,
    sla_mappings: std::collections::BTreeMap<String, i64>,
}

#[derive(Default)]
struct AssetsSummary {
    seen: usize,
    excluded: usize,
    eligible: usize,
    synced: usize,
    renamed: u64,
    deactivated: u64,
    reactivated: u64,
}
#[derive(Default)]
struct BaselineSummary {
    processed: usize,
    created: u64,
    refreshed: u64,
    reopened: u64,
    skipped: u64,
}

impl BaselineSummary {
    fn merge(&mut self, o: BaselineSummary) {
        self.processed += o.processed;
        self.created += o.created;
        self.refreshed += o.refreshed;
        self.reopened += o.reopened;
        self.skipped += o.skipped;
    }
}
#[derive(Default)]
struct DeltaSummary {
    processed: usize,
    created: u64,
    refreshed: u64,
    reopened: u64,
    mitigated: u64,
    fixed_absent: u64,
    deduplicated: u64,
    rbac_moves: u64,
    skipped: u64,
    invalid: u64,
}

impl DeltaSummary {
    fn merge(&mut self, o: DeltaSummary) {
        self.processed += o.processed;
        self.created += o.created;
        self.refreshed += o.refreshed;
        self.reopened += o.reopened;
        self.mitigated += o.mitigated;
        self.fixed_absent += o.fixed_absent;
        self.deduplicated += o.deduplicated;
        self.rbac_moves += o.rbac_moves;
        self.skipped += o.skipped;
    }
}

/// Eager finding-ID writes (§6.6) buffered and flushed in one transaction per
/// window, bounding crash exposure to the last buffered events (natural-key
/// reconciliation re-derives them on the next run).
#[derive(Default)]
struct PendingFindings {
    entries: Vec<(String, Occurrence, Option<i64>)>,
}

impl PendingFindings {
    const FLUSH_THRESHOLD: usize = 256;

    fn push(&mut self, key: String, occ: &Occurrence, id: Option<i64>) {
        self.entries.push((key, occ.clone(), id));
    }

    fn is_full(&self) -> bool {
        self.entries.len() >= Self::FLUSH_THRESHOLD
    }

    fn flush(&mut self, state: &State) -> Result<()> {
        if !self.entries.is_empty() {
            state.finding_upsert_many(&self.entries)?;
            self.entries.clear();
        }
        Ok(())
    }
}

/// Outcome of resolving a vulnerability row's device reference.
enum MachineResolution {
    Mapped(MachineMapping),
    /// Row deliberately not processed (counted + logged, never swallowed).
    Skip(&'static str),
}

/// Bounded machine-level parallelism across the phases.
const CONCURRENCY: usize = 8;
/// DefectDojo `Finding.file_path` max_length.
const FILE_PATH_MAX: usize = 4000;
const PRODUCT_DESCRIPTION_MAX: usize = 4000;

/// Pure device-id resolution decision. Unknown and inactive devices skip the
/// row so one offboarded machine's lingering data cannot block the import.
fn decide_resolution(mapped: Option<MachineMapping>, in_inventory: bool) -> MachineResolution {
    match (mapped, in_inventory) {
        (Some(mm), _) => MachineResolution::Mapped(mm),
        (None, true) => MachineResolution::Skip("device not in active set"),
        (None, false) => MachineResolution::Skip("unresolved device reference"),
    }
}

fn product_metadata_patch(current: &Value, defender_tags: &[String], criticality: Option<&str>) -> Value {
    let mut patch = serde_json::Map::new();
    let mut tags: Vec<String> = current
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tag| tag.as_str().map(str::to_string))
        .collect();
    let old_len = tags.len();
    for tag in defender_tags {
        if !tags.contains(tag) {
            tags.push(tag.clone());
        }
    }
    if tags.len() != old_len {
        patch.insert("tags".into(), json!(tags));
    }
    if criticality.is_some()
        && current.get("business_criticality").and_then(Value::as_str) != criticality
    {
        patch.insert("business_criticality".into(), json!(criticality));
    }
    Value::Object(patch)
}

/// The sync owns this line, not the Product's business lifecycle. Keep status
/// and ownership ahead of display metadata when enforcing the API length limit.
fn product_inventory_description(description: &str, active: bool) -> String {
    const PREFIX: &str = "Defender inventory status: ";
    let mut lines: Vec<_> = description
        .lines()
        .filter(|line| !line.starts_with(PREFIX))
        .collect();
    lines.sort_by_key(|line| !line.starts_with("MachineId: ["));
    let metadata = lines.join("\n");
    let status = if active {
        "Active"
    } else {
        "Inactive (outside active inventory)"
    };
    let description = format!("{PREFIX}{status}\n{metadata}");
    // Reserve the final newline so truncation stays idempotent on replay.
    format!("{}\n", domain::truncate_utf8(&description, PRODUCT_DESCRIPTION_MAX - 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventOutcome {
    Dedup,
    Created,
    Refreshed,
    Reopened,
    Mitigated,
    FixedAbsent,
}

/// Build the shared HTTP client with the configured TLS roots (§3.1, §2.3).
fn build_http_client(cfg: &Config) -> Result<Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(cfg.http_connect_timeout)
        .timeout(cfg.http_request_timeout)
        .user_agent(concat!("defender-dojo-sync/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = &cfg.dd_ca_bundle_path {
        let pem = std::fs::read(p)
            .map_err(|e| SyncError::Config(format!("DD_CA_BUNDLE_PATH unreadable: {e}")))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| SyncError::Config(format!("DD_CA_BUNDLE_PATH invalid PEM: {e}")))?;
        for c in certs {
            b = b.add_root_certificate(c);
        }
    }
    // reqwest strips Authorization/Cookie headers across-origin on redirects by default.
    b.build().map_err(SyncError::Http)
}

/// Reference entities (product type / test type / environment) are matched
/// by name client-side because DRF ignores unknown filter params (§3.2).
fn engagement_matches(v: &Value, name: &str, product_id: i64) -> bool {
    v.get("name").and_then(Value::as_str) == Some(name)
        && defectdojo::references_id(v, "product", product_id)
}

fn test_matches(v: &Value, title: &str, engagement_id: i64, test_type_id: i64) -> bool {
    v.get("title").and_then(Value::as_str) == Some(title)
        && defectdojo::references_id(v, "engagement", engagement_id)
        && defectdojo::references_id(v, "test_type", test_type_id)
}

async fn ensure_named(dojo: &DojoClient, label: &str, path: &str, name: &str) -> Result<i64> {
    let n = name.to_string();
    // This collection advertises pagination only, not server-side name filtering.
    let params = if path == "development_environments/" {
        Vec::new()
    } else {
        vec![("name", n.clone())]
    };
    dojo.lookup_or_create(
        label,
        path,
        &params,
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

impl App {
    /// §9.4 startup checks: Defender token + machines access, DD auth, reference
    /// entity resolution/creation. Failure is a startup failure (exit 2).
    pub async fn start(cfg: Config, state: State) -> Result<App> {
        let sla_config = SlaConfig::load(&cfg.sla_config_path)?;
        let http = build_http_client(&cfg)?;
        let defender = DefenderClient::new(http.clone(), &cfg);
        defender.check_access().await?;

        let mut dojo = DojoClient::new(http, &cfg);
        dojo.check_auth().await?;
        dojo.validate_schema().await?;
        let sla_mappings = sla_config.ensure(&dojo).await?;

        // Reference entities don't reliably honour the server-side `name` filter
        // (DRF ignores unknown filter params), so match the name client-side.
        let product_type_id = ensure_named(
            &dojo,
            "product type",
            "product_types/",
            &cfg.product_type_name,
        )
        .await?;
        let test_type_id = ensure_named(&dojo, "test type", "test_types/", &cfg.test_type_name)
            .await?;
        let environment_id = ensure_named(
            &dojo,
            "environment",
            "development_environments/",
            &cfg.environment_name,
        )
        .await?;

        Ok(App {
            cfg,
            state,
            defender,
            dojo,
            product_type_id,
            test_type_id,
            environment_id,
            sla_mappings,
        })
    }

    pub async fn run_once(&self, mode: &str) -> Result<()> {
        let run_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        self.state.run_insert(&run_id, mode, now)?;
        info!(run_id = %run_id, %mode, "run started");
        let result = self.phases(&run_id, now).await;
        match &result {
            Ok(()) => {
                let _ = self.state.run_finish(&run_id, "success", None, None, None);
            }
            Err(e) => {
                let _ = self
                    .state
                    .run_finish(&run_id, "failed", None, None, Some(safe_code(e)));
            }
        }
        result
    }

    async fn phases(&self, _run_id: &str, now: DateTime<Utc>) -> Result<()> {
        let cursor = self.state.get_cursor()?;
        let bootstrap = cursor.is_none() && self.cfg.run_baseline;
        let bootstrap_started_at = if bootstrap { Some(Utc::now()) } else { None };

        let assets_t0 = std::time::Instant::now();
        let inventory = match self.assets_phase(_run_id).await {
            Ok((s, inventory)) => {
                info!(
                    "run summary: phase=assets seen={} excluded={} eligible={} synced={} renamed={} deactivated={} reactivated={} failed=0 snapshot_complete=true duration_ms={}",
                    s.seen, s.excluded, s.eligible, s.synced, s.renamed, s.deactivated, s.reactivated,
                    assets_t0.elapsed().as_millis()
                );
                inventory
            }
            Err(e) => {
                error!(
                    "run summary: phase=assets outcome=failed error_code={} duration_ms={}",
                    safe_code(&e),
                    assets_t0.elapsed().as_millis()
                );
                return Err(e);
            }
        };

        // Machine mappings are final once the assets phase has run; load them
        // once for the baseline/delta phases instead of per event.
        let mappings: HashMap<String, MachineMapping> = self
            .state
            .machine_all()?
            .into_iter()
            .map(|mm| (mm.machine_id.to_lowercase(), mm))
            .collect();

        if let Some(ts) = bootstrap_started_at {
            let baseline_t0 = std::time::Instant::now();
            match self.baseline_phase(now, &inventory, &mappings).await {
                Ok(s) => {
                    info!(
                        "run summary: phase=baseline processed={} created={} refreshed={} reopened={} skipped={} failed=0 duration_ms={}",
                        s.processed, s.created, s.refreshed, s.reopened, s.skipped,
                        baseline_t0.elapsed().as_millis()
                    );
                    if s.skipped > 0 {
                        warn!(skipped = s.skipped, "baseline skipped rows for devices outside the active set or unresolvable (hashed ids at debug level)");
                    }
                }
                Err(e) => {
                    error!(
                        "run summary: phase=baseline outcome=failed error_code={} duration_ms={}",
                        safe_code(&e),
                        baseline_t0.elapsed().as_millis()
                    );
                    return Err(e);
                }
            }
            // §1.4: bootstrap cursor = bootstrap_started_at - overlap, persisted before delta.
            let initial = ts - Duration::seconds(self.cfg.cursor_overlap_seconds);
            self.state.persist_initial_cursor(initial, Utc::now())?;
            self.delta_guarded(now, initial, &inventory, &mappings).await
        } else if let Some(c) = cursor {
            self.delta_guarded(now, c, &inventory, &mappings).await
        } else {
            // No cursor, baseline disabled: delta starts at now - lookback (§1.4).
            let initial = now - Duration::hours(self.cfg.max_lookback_hours as i64);
            self.delta_guarded(now, initial, &inventory, &mappings).await
        }
    }

    async fn delta_guarded(
        &self,
        now: DateTime<Utc>,
        before: DateTime<Utc>,
        inventory: &HashSet<String>,
        mappings: &HashMap<String, MachineMapping>,
    ) -> Result<()> {
        let delta_t0 = std::time::Instant::now();
        match self.delta_phase(now, before, inventory, mappings).await {
            Ok((s, after)) => {
                let after_str = after
                    .map(domain::rfc3339_utc)
                    .unwrap_or_else(|| domain::rfc3339_utc(before));
                info!(
                    "run summary: phase=delta processed={} created={} refreshed={} reopened={} mitigated={} fixed_absent={} deduplicated={} rbac_moves={} skipped={} invalid={} failed=0 cursor_before={} cursor_after={} duration_ms={}",
                    s.processed, s.created, s.refreshed, s.reopened, s.mitigated, s.fixed_absent, s.deduplicated, s.rbac_moves, s.skipped, s.invalid,
                    domain::rfc3339_utc(before), after_str,
                    delta_t0.elapsed().as_millis()
                );
                if s.skipped > 0 || s.invalid > 0 {
                    warn!(skipped = s.skipped, invalid = s.invalid, "delta skipped rows (unresolvable devices and/or malformed events; hashed ids at debug level)");
                }
                Ok(())
            }
            Err(e) => {
                // Failed phase: cursor unchanged (oracle 17, 56).
                error!(
                    "run summary: phase=delta outcome=failed cursor_before={} cursor_after={} error_code={} duration_ms={}",
                    domain::rfc3339_utc(before), domain::rfc3339_utc(before), safe_code(&e),
                    delta_t0.elapsed().as_millis()
                );
                Err(e)
            }
        }
    }

    // ----------------------------------------------------------- assets

    async fn assets_phase(&self, run_id: &str) -> Result<(AssetsSummary, HashSet<String>)> {
        let machines = self.defender.fetch_machines().await?;
        self.sync_inventory(run_id, &machines).await
    }

    /// Reconcile only a fully fetched inventory; a fetch/pagination failure
    /// above must never enter the inactive-device sweep.
    async fn sync_inventory(
        &self,
        run_id: &str,
        machines: &[Machine],
    ) -> Result<(AssetsSummary, HashSet<String>)> {
        let mut s = AssetsSummary {
            seen: machines.len(),
            ..Default::default()
        };
        // Every device id present in this run's inventory (eligible or not),
        // lowercased. Baseline/Delta use it to distinguish inactive devices
        // from unknown device ids. Excluded machines are excluded from the
        // inventory too: their delta rows resolve as "not in active set".
        let inventory: HashSet<String> = machines
            .iter()
            .filter(|m| !m.excluded())
            .map(|m| m.id.to_lowercase())
            .collect();
        let mut eligible: Vec<Machine> = Vec::new();
        for m in machines {
            if m.excluded() {
                s.excluded += 1;
                debug!(phase = "assets", machine = %domain::source_hash12(&m.id), "machine skipped (excluded)");
                continue;
            }
            if !m.eligible() {
                debug!(phase = "assets", machine = %domain::source_hash12(&m.id), health = ?m.health_status, "machine skipped (not eligible)");
                continue;
            }
            s.eligible += 1;
            eligible.push(m.clone());
        }
        // §3.6 provisioning is per-machine independent; run bounded-concurrency
        // so N machines no longer serialize ~N HTTP round trips.
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
        let mut tasks = tokio::task::JoinSet::new();
        for m in eligible {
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
                Ok(Ok((renamed, reactivated))) => {
                    s.synced += 1;
                    s.renamed += u64::from(renamed);
                    s.reactivated += u64::from(reactivated);
                }
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                        tasks.abort_all();
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(SyncError::Abort(format!(
                            "machine task panicked: {e}"
                        )));
                        tasks.abort_all();
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        // §7.4 deactivation sweep only after a fully successful inventory fetch +
        // page termination. Unreachable here if any machine/remote op failed.
        let by_id: HashMap<_, _> = machines.iter().map(|m| (m.id.to_lowercase(), m)).collect();
        for mm in self.state.machines_outside_snapshot(run_id)? {
            let machine = by_id.get(&mm.machine_id.to_lowercase()).copied();
            s.deactivated += u64::from(self.mark_machine_inactive(&mm, machine).await?);
        }
        Ok((s, inventory))
    }

    /// Only called after a complete successful inventory. Repair descriptions
    /// of already-inactive mappings too, without resetting their original time.
    async fn mark_machine_inactive(&self, mm: &MachineMapping, machine: Option<&Machine>) -> Result<bool> {
        let product = self.dojo.get_product(mm.product_id).await?;
        let current = product
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| SyncError::Protocol("product missing description".into()))?;
        let description = product_inventory_description(current, false);
        // Offboarded devices have no source row: use their last synced criticality.
        // A present row with an unknown value must not fall back to stale metadata.
        let criticality = match machine {
            Some(m) => m.criticality(),
            None => product.get("business_criticality").and_then(Value::as_str),
        };
        let mut patch = product_metadata_patch(&product, &[], criticality);
        let sla_patch = sla::product_patch(&product, sla::mapped_id(&self.sla_mappings, criticality));
        let fields = patch.as_object_mut().expect("metadata patch is an object");
        fields.extend(sla_patch.as_object().unwrap().clone());
        if current != description {
            fields.insert("description".into(), json!(description));
        }
        if !fields.is_empty() {
            self.dojo.patch(&format!("products/{}/", mm.product_id), &patch).await?;
        }
        let changed = mm.deactivated_at.is_none();
        if changed {
            self.state
                .machine_set_deactivated(&mm.machine_id, Some(Utc::now()))?;
        }
        Ok(changed)
    }

    /// §3.6 product resolution. Identity is the machine-id ownership marker in
    /// the description, never the name alone. DefectDojo enforces a *globally*
    /// unique product name, so when the bare hostname is already taken by a
    /// product that is not ours, we disambiguate with the machine hash instead
    /// of adopting the unrelated product (oracle 33) or failing the unique
    /// constraint. Product identity stays the machine->id mapping (§7.1).
    async fn ensure_product(&self, m: &Machine, display: &str, desc: &str) -> Result<i64> {
        let pt = self.product_type_id;
        let marker = domain::ownership_marker(&m.id);
        let all = self
            .dojo
            .list_all(
                "products/",
                &[("name", display.to_string()), ("prod_type", pt.to_string())],
            )
            .await?;
        // Client-side partition (the server-side name/prod_type filters are not
        // guaranteed across releases): only same-name products in our prod_type.
        let mut owned: Vec<&Value> = Vec::new();
        let mut name_taken_by_other = false;
        for v in &all {
            if v.get("prod_type").and_then(Value::as_i64) != Some(pt) {
                continue;
            }
            if v.get("name").and_then(Value::as_str) != Some(display) {
                continue;
            }
            let d = v.get("description").and_then(Value::as_str).unwrap_or("");
            if d.contains(&marker) {
                owned.push(v);
            } else {
                name_taken_by_other = true;
            }
        }
        if owned.len() > 1 {
            return Err(SyncError::Abort(format!(
                "ambiguous product: {} products claim machine {}",
                owned.len(),
                m.id
            )));
        }
        if let Some(v) = owned.first() {
            return value_id(v, "product");
        }
        // No owned product. If the bare name is held by a non-owned product, the
        // global unique constraint would reject a second create, so disambiguate.
        let product_name = if name_taken_by_other {
            let hash = domain::source_hash12(&m.id);
            format!("{display} #{hash}")
        } else {
            display.to_string()
        };
        let mut body = json!({
            "name": product_name.clone(),
            "description": desc,
            "prod_type": pt,
            "tags": m.tags(),
        });
        if let Some(criticality) = m.criticality() {
            body["business_criticality"] = json!(criticality);
        }
        let params = vec![
            ("name", product_name.clone()),
            ("prod_type", pt.to_string()),
        ];
        self.dojo
            .lookup_or_create("product", "products/", &params, &body, move |v: &Value| {
                v.get("description")
                    .and_then(Value::as_str)
                    .map(|d| d.contains(&marker))
                    .unwrap_or(false)
            })
            .await
    }

    async fn sync_machine(&self, m: &Machine, snapshot: &str) -> Result<(bool, bool)> {
        let orig = m.hostname().map(str::to_string);
        let sanitised = domain::sanitize_hostname(orig.as_deref().unwrap_or(""), &m.id);
        let display = domain::display_name(orig.as_deref(), &m.id);
        let desc = domain::product_description(
            &self.cfg.product_description,
            &domain::MachineDesc {
                machine_id: &m.id,
                original_hostname: orig.as_deref(),
                os_platform: m.os_platform.as_deref(),
                os_version: m.os_version.as_deref(),
                os_architecture: m.os_architecture.as_deref(),
                version: m.version.as_deref(),
                os_build: m.os_build.as_deref(),
                last_seen: m.last_seen.as_deref(),
                health_status: m.health_status.as_deref(),
                onboarding_status: m.onboarding_status.as_deref(),
                managed_by: m.managed_by.as_deref(),
            },
        );
        let desc = product_inventory_description(&desc, true);

        match self.state.machine_get(&m.id)? {
            Some(mut mm) => {
                let product = self.dojo.get_product(mm.product_id).await?;
                let mut patch = product_metadata_patch(&product, &m.tags(), m.criticality());
                let sla_patch = sla::product_patch(&product, sla::mapped_id(&self.sla_mappings, m.criticality()));
                let fields = patch.as_object_mut().expect("metadata patch is an object");
                fields.extend(sla_patch.as_object().unwrap().clone());
                if product.get("description").and_then(Value::as_str) != Some(desc.as_str()) {
                    fields.insert("description".into(), json!(desc));
                }
                let renamed = mm.original_hostname.as_deref() != orig.as_deref();
                if renamed {
                    fields.insert("name".into(), json!(display));
                }
                if !fields.is_empty() {
                    self.dojo
                        .patch(&format!("products/{}/", mm.product_id), &patch)
                        .await?;
                }
                // §7.6: only the managed description and local state change.
                // Never send Product active/lifecycle or retire an unhealthy host.
                let reactivated = mm.deactivated_at.is_some();
                // §7.5 rename.
                if renamed {
                    if let Some(eid) = mm.endpoint_id {
                        self.dojo.patch_endpoint_host(eid, &sanitised).await?;
                    }
                }
                mm.original_hostname = orig;
                mm.sanitised_hostname = sanitised;
                mm.os_platform = m.os_platform.clone();
                mm.os_version = m.os_version.clone();
                mm.snapshot = Some(snapshot.to_string());
                mm.deactivated_at = None;
                self.state.machine_upsert(&mm)?;
                Ok((renamed, reactivated))
            }
            None => {
                // §3.6 new machine: ownership-marker filter prevents adoption of
                // an unrelated Product that merely shares the display name.
                let product_id = self.ensure_product(m, &display, &desc).await?;
                // Also covers an owned Product recovered without a local mapping.
                if let Some(id) = sla::mapped_id(&self.sla_mappings, m.criticality()) {
                    self.dojo.patch(&format!("products/{product_id}/"), &json!({"sla_configuration": id})).await?;
                }

                let today = Utc::now().date_naive();
                let far = today + Duration::days(3650);
                let engagement_id = self
                    .dojo
                    .lookup_or_create(
                        "engagement",
                        "engagements/",
                        &[
                            ("name", self.cfg.engagement_name.clone()),
                            ("product", product_id.to_string()),
                        ],
                        &json!({
                            "name": self.cfg.engagement_name.clone(),
                            "product": product_id,
                            "target_start": today.to_string(),
                            "target_end": far.to_string(),
                            "status": "In Progress",
                        }),
                        {
                            let name = self.cfg.engagement_name.clone();
                            move |v| engagement_matches(v, &name, product_id)
                        },
                    )
                    .await?;

                let now_str = domain::rfc3339_utc(Utc::now());
                let far_str = domain::rfc3339_utc(Utc::now() + Duration::days(3650));
                let test_id = self
                    .dojo
                    .lookup_or_create(
                        "test",
                        "tests/",
                        &[
                            ("engagement", engagement_id.to_string()),
                            ("title", self.cfg.test_name.clone()),
                        ],
                        &json!({
                            "title": self.cfg.test_name.clone(),
                            "test_type": self.test_type_id,
                            "engagement": engagement_id,
                            "environment": self.environment_id,
                            "target_start": now_str,
                            "target_end": far_str,
                        }),
                        {
                            let title = self.cfg.test_name.clone();
                            let test_type_id = self.test_type_id;
                            move |v| test_matches(v, &title, engagement_id, test_type_id)
                        },
                    )
                    .await?;

                let endpoint_id = self.dojo.create_endpoint(&sanitised, product_id).await?;

                self.state.machine_upsert(&MachineMapping {
                    machine_id: m.id.clone(),
                    product_id,
                    engagement_id,
                    test_id,
                    endpoint_id,
                    original_hostname: orig,
                    sanitised_hostname: sanitised,
                    os_platform: m.os_platform.clone(),
                    os_version: m.os_version.clone(),
                    snapshot: Some(snapshot.to_string()),
                    deactivated_at: None,
                })?;
                Ok((false, false))
            }
        }
    }

    // --------------------------------------------------------- baseline

    async fn baseline_phase(
        &self,
        now: DateTime<Utc>,
        inventory: &HashSet<String>,
        mappings: &HashMap<String, MachineMapping>,
    ) -> Result<BaselineSummary> {
        let rows = self.defender.fetch_baseline().await?;
        let groups = group_baseline_rows(&rows)?;
        let rows = std::sync::Arc::new(rows);
        let inventory = std::sync::Arc::new(inventory.clone());
        let mappings = std::sync::Arc::new(mappings.clone());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
        let mut tasks = tokio::task::JoinSet::new();
        for (_machine_key, indices) in groups {
            let app = self.clone();
            let rows = rows.clone();
            let inventory = inventory.clone();
            let mappings = mappings.clone();
            let sem = sem.clone();
            tasks.spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let mut local = BaselineSummary::default();
                let mut caches: HashMap<i64, FindingCache> = HashMap::new();
                let mut pending = PendingFindings::default();
                for &i in &indices {
                    let row = &rows[i];
                    let occ = row.occurrence().expect("grouped row validated");
                    let machine = match app.resolve_machine(&occ.machine_id, &inventory, &mappings) {
                        MachineResolution::Mapped(mm) => mm,
                        MachineResolution::Skip(reason) => {
                            local.skipped += 1;
                            debug!(phase = "baseline", device = %domain::source_hash12(&occ.machine_id), reason, "row skipped");
                            continue;
                        }
                    };
                    let outcome = app
                        .apply_occurrence(
                            row,
                            &occ,
                            Status::New,
                            None,
                            None,
                            &machine,
                            &mut caches,
                            &mut pending,
                            now,
                        )
                        .await?;
                    if pending.is_full() {
                        pending.flush(&app.state)?;
                    }
                    match outcome {
                        EventOutcome::Created => local.created += 1,
                        EventOutcome::Refreshed => local.refreshed += 1,
                        EventOutcome::Reopened => local.reopened += 1,
                        // Mitigated/FixedAbsent/Dedup are unreachable with
                        // Status::New and no event tuple (baseline never dedups).
                        _ => {}
                    }
                    local.processed += 1;
                    debug!(
                        phase = "baseline",
                        machine = %domain::source_hash12(&machine.machine_id),
                        occurrence = %occ.key(),
                        outcome = ?outcome,
                        "baseline row applied"
                    );
                }
                pending.flush(&app.state)?;
                Ok(local)
            });
        }
        let mut s = BaselineSummary::default();
        let mut first_err = None;
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(Ok(local)) => s.merge(local),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                        tasks.abort_all();
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(SyncError::Abort(format!(
                            "baseline task panicked: {e}"
                        )));
                        tasks.abort_all();
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(s)
    }

    // ------------------------------------------------------------ delta

    async fn delta_phase(
        &self,
        now: DateTime<Utc>,
        before: DateTime<Utc>,
        inventory: &HashSet<String>,
        mappings: &HashMap<String, MachineMapping>,
    ) -> Result<(DeltaSummary, Option<DateTime<Utc>>)> {
        let (since, clamped) = domain::requested_since(before, now, self.cfg.max_lookback_hours);
        if clamped {
            warn!(
                cursor = %domain::rfc3339_utc(before),
                requested = %domain::rfc3339_utc(since),
                "delta cursor older than configured lookback; clamped"
            );
        }
        let rows = self.defender.fetch_delta(since).await?;

        let (events, invalid_rows) = collect_events(&rows);
        let resolved = domain::resolve_events(events);

        let mut s = DeltaSummary {
            invalid: invalid_rows,
            ..Default::default()
        };
        let groups = partition_resolved_events(resolved, &rows)?;
        let rows = std::sync::Arc::new(rows);
        let inventory = std::sync::Arc::new(inventory.clone());
        let mappings = std::sync::Arc::new(mappings.clone());
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
        let mut tasks = tokio::task::JoinSet::new();
        for (_machine_key, events) in groups {
            let app = self.clone();
            let rows = rows.clone();
            let inventory = inventory.clone();
            let mappings = mappings.clone();
            let sem = sem.clone();
            tasks.spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let mut local = DeltaSummary::default();
                let mut watermarks: Vec<Watermark> = Vec::new();
                let mut max_ts: Option<DateTime<Utc>> = None;
                // §3.4 batching: one Findings fetch per machine (test), matched in memory.
                let mut caches: HashMap<i64, FindingCache> = HashMap::new();
                let mut pending = PendingFindings::default();
                for rev in &events {
                    let row = &rows[rev.event_index];
                    let occ = row.occurrence().expect("event validated");
                    let machine = match app.resolve_machine(&occ.machine_id, &inventory, &mappings) {
                        MachineResolution::Mapped(mm) => mm,
                        MachineResolution::Skip(reason) => {
                            local.skipped += 1;
                            debug!(phase = "delta", device = %domain::source_hash12(&occ.machine_id), reason, "event skipped");
                            continue;
                        }
                    };
                    let outcome = app
                        .apply_occurrence(
                            row,
                            &occ,
                            rev.status,
                            Some(rev.tuple.0),
                            Some(&rev.tuple),
                            &machine,
                            &mut caches,
                            &mut pending,
                            now,
                        )
                        .await?;
                    max_ts = Some(max_ts.map_or(rev.tuple.0, |m| m.max(rev.tuple.0)));
                    if pending.is_full() {
                        pending.flush(&app.state)?;
                    }
                    if outcome != EventOutcome::Dedup {
                        watermarks.push(Watermark {
                            occ: occ.clone(),
                            tuple: rev.tuple.clone(),
                        });
                    }
                    match outcome {
                        EventOutcome::Dedup => local.deduplicated += 1,
                        EventOutcome::Created => local.created += 1,
                        EventOutcome::Refreshed => local.refreshed += 1,
                        EventOutcome::Reopened => local.reopened += 1,
                        EventOutcome::Mitigated => local.mitigated += 1,
                        EventOutcome::FixedAbsent => local.fixed_absent += 1,
                    }
                    if rev.rbac_move {
                        local.rbac_moves += 1;
                    }
                    local.processed += 1;
                    debug!(
                        phase = "delta",
                        machine = %domain::source_hash12(&machine.machine_id),
                        occurrence = %occ.key(),
                        status = rev.status.as_str(),
                        event_id_hash = %domain::source_hash12(&rev.tuple.1),
                        outcome = ?outcome,
                        rbac_move = rev.rbac_move,
                        "delta event applied"
                    );
                }
                pending.flush(&app.state)?;
                Ok((local, watermarks, max_ts))
            });
        }
        let mut all_watermarks: Vec<Watermark> = Vec::new();
        let mut max_ts: Option<DateTime<Utc>> = None;
        let mut first_err = None;
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(Ok((local, wms, ts))) => {
                    s.merge(local);
                    all_watermarks.extend(wms);
                    max_ts = match (max_ts, ts) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                }
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                        tasks.abort_all();
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(SyncError::Abort(format!(
                            "delta task panicked: {e}"
                        )));
                        tasks.abort_all();
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        all_watermarks.sort_by(|a, b| a.tuple.cmp(&b.tuple));

        let after =
            max_ts.map(|mx| domain::next_cursor(before, mx, self.cfg.cursor_overlap_seconds));
        self.state.commit_delta(after, now, &all_watermarks)?;
        Ok((s, after))
    }

    /// Shared occurrence pipeline (baseline + delta). Staleness applies only
    /// when a delta event tuple is provided; baseline passes `None` (no
    /// watermark, no dedup) with `Status::New`.
    #[allow(clippy::too_many_arguments)]
    async fn apply_occurrence(
        &self,
        row: &VulnRow,
        occ: &Occurrence,
        status: Status,
        event_ts: Option<DateTime<Utc>>,
        tuple: Option<&EventTuple>,
        machine: &MachineMapping,
        caches: &mut HashMap<i64, FindingCache>,
        pending: &mut PendingFindings,
        now: DateTime<Utc>,
    ) -> Result<EventOutcome> {
        if let (Some(t), Some(w)) = (
            tuple,
            self.state.finding_get(&occ.key())?.and_then(|m| m.last_event),
        ) {
            if domain::is_stale(t, &w) {
                return Ok(EventOutcome::Dedup);
            }
        }

        // One paginated fetch per machine; subsequent events hit the in-memory cache.
        let cache = match caches.entry(machine.test_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let fs = self.dojo.find_findings_by_test(machine.test_id).await?;
                e.insert(FindingCache::from_findings(fs))
            }
        };

        let payload = self.build_payload(row, occ, machine, now, event_ts);
        let remote = self.resolve_remote_batched(occ, cache, pending).await?;
        let state = remote_state(&remote);

        match domain::decide(status, state) {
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
                pending.push(payload.key, occ, Some(id));
                Ok(EventOutcome::Created)
            }
            Action::Refresh => {
                let r = remote.unwrap();
                self.dojo
                    .patch(
                        &format!("findings/{}/", r.id),
                        &defectdojo::refresh_body(&payload, false),
                    )
                    .await?;
                cache.set_lifecycle(r.id, true, false);
                Ok(EventOutcome::Refreshed)
            }
            Action::Reopen => {
                let r = remote.unwrap();
                self.dojo
                    .patch(
                        &format!("findings/{}/", r.id),
                        &defectdojo::refresh_body(&payload, true),
                    )
                    .await?;
                cache.set_lifecycle(r.id, true, false);
                Ok(EventOutcome::Reopened)
            }
            Action::RefreshExceptioned => {
                let r = remote.unwrap();
                self.dojo
                    .patch(
                        &format!("findings/{}/", r.id),
                        &defectdojo::exceptioned_refresh_body(&payload),
                    )
                    .await?;
                Ok(EventOutcome::Refreshed)
            }
            Action::Mitigate => {
                let r = remote.unwrap();
                self.dojo
                    .patch(
                        &format!("findings/{}/", r.id),
                        &defectdojo::mitigate_body(payload.mitigation.clone()),
                    )
                    .await?;
                cache.set_lifecycle(r.id, false, true);
                Ok(EventOutcome::Mitigated)
            }
            Action::FixedAbsent => Ok(EventOutcome::FixedAbsent),
        }
    }

    // -------------------------------------------------------- resolution

    /// §7.1: deviceId is the sole machine identity; hostname is display metadata.
    /// Pure lookup in the per-run mapping snapshot (loaded once in `phases`).
    fn resolve_machine(
        &self,
        device_id: &str,
        inventory: &HashSet<String>,
        mappings: &HashMap<String, MachineMapping>,
    ) -> MachineResolution {
        decide_resolution(
            mappings.get(&device_id.to_lowercase()).cloned(),
            inventory.contains(&device_id.to_lowercase()),
        )
    }

    /// §5.6 batched resolution used by both phases: consult the per-test
    /// snapshot first; only a stored id missing from the snapshot issues a single
    /// GET (404 ⇒ repair per §5.6, otherwise the finding simply postdates the
    /// snapshot). Adoption writes are buffered into `pending`.
    async fn resolve_remote_batched(
        &self,
        occ: &Occurrence,
        cache: &FindingCache,
        pending: &mut PendingFindings,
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
                pending.push(key, occ, Some(f.id));
                Ok(Some(f.clone()))
            }
            None => Ok(None),
        }
    }

    // --------------------------------------------------------- payloads

    fn build_payload(
        &self,
        row: &VulnRow,
        occ: &Occurrence,
        machine: &MachineMapping,
        now: DateTime<Utc>,
        event_ts: Option<DateTime<Utc>>,
    ) -> FindingPayload {
        let severity = domain::normalise_severity(row.vulnerability_severity_level.as_deref());
        let (verified, unknown_exploit) = domain::exploit_verified(
            row.is_exploit_available,
            row.exploitability_level.as_deref(),
        );
        if unknown_exploit {
            warn!("unknown exploitabilityLevel value observed (counter incremented; raw value not logged)");
        }
        let first_seen = row
            .first_seen_timestamp
            .as_deref()
            .and_then(domain::parse_source_ts);
        let last_seen = row
            .last_seen_timestamp
            .as_deref()
            .and_then(domain::parse_source_ts);
        let date = first_seen.or(event_ts).unwrap_or(now).date_naive();
        let device = row
            .device_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| machine.sanitised_hostname.clone());

        FindingPayload {
            key: occ.key(),
            title: domain::finding_title(
                row.cve_id.as_deref(),
                row.software_name.as_deref(),
                row.software_version.as_deref(),
                &device,
            ),
            severity,
            numerical: domain::numerical_severity(severity),
            date: date.to_string(),
            description: build_description(row, occ, &device, first_seen, last_seen),
            mitigation: domain::mitigation_text(
                row.recommended_security_update.as_deref(),
                row.recommended_security_update_url.as_deref(),
                row.software_name.as_deref(),
            ),
            component_name: occ.name.clone(),
            component_version: occ.version.clone(),
            cve: occ.cve.clone(),
            verified,
            known_exploited: verified,
            file_path: file_path_value(row),
            test_id: machine.test_id,
            endpoint_id: self.dojo.endpoint_id(machine.endpoint_id),
            test_type_id: self.test_type_id,
        }
    }
}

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

    fn set_lifecycle(&mut self, id: i64, active: bool, mitigated: bool) {
        if let Some(finding) = self.by_id.get_mut(&id) {
            finding.active = active;
            finding.mitigated = mitigated;
        }
        for finding in self.by_key.values_mut().flatten().filter(|f| f.id == id) {
            finding.active = active;
            finding.mitigated = mitigated;
        }
    }

    /// Natural-key lookup preserving the ambiguous-match abort (§5.6 step 5).
    fn resolve_key(&self, key: &str) -> Result<Option<&RemoteFinding>> {
        match self.by_key.get(key).map(Vec::as_slice) {
            None | Some([]) => Ok(None),
            Some([f]) => Ok(Some(f)),
            Some(_) => Err(SyncError::Abort("ambiguous finding lookup for key".into())),
        }
    }
}

/// Reason + hashed device for a malformed delta row. Carries only safe values.
#[derive(Debug)]
struct SkipRow {
    reason: &'static str,
    device_hash: Option<String>,
}

/// §5.2 (amended): a row failing any event check is skipped, never an abort.
fn validate_event(row: &VulnRow, index: usize) -> std::result::Result<Event, SkipRow> {
    let Some(occ) = row.occurrence() else {
        return Err(SkipRow {
            reason: "missing deviceId",
            device_hash: None,
        });
    };
    let hash = Some(domain::source_hash12(&occ.machine_id));
    let Some(id) = row.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(SkipRow {
            reason: "missing event id",
            device_hash: hash,
        });
    };
    let Some(ts) = row
        .event_timestamp
        .as_deref()
        .and_then(domain::parse_source_ts)
    else {
        return Err(SkipRow {
            reason: "missing/invalid eventTimestamp",
            device_hash: hash,
        });
    };
    let Some(status) = row.status.as_deref().and_then(domain::Status::parse) else {
        return Err(SkipRow {
            reason: "missing/unknown status",
            device_hash: hash,
        });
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

/// Group resolved events by (lowercased) machine id, preserving per-machine
/// tuple order; groups sorted by machine id for deterministic task order.
fn partition_resolved_events(
    resolved: Vec<ResolvedEvent>,
    rows: &[VulnRow],
) -> Result<Vec<(String, Vec<ResolvedEvent>)>> {
    let mut by_machine: HashMap<String, Vec<ResolvedEvent>> = HashMap::new();
    for rev in resolved {
        let occ = rows[rev.event_index]
            .occurrence()
            .expect("event validated before grouping");
        by_machine
            .entry(occ.machine_id.to_lowercase())
            .or_default()
            .push(rev);
    }
    let mut groups: Vec<(String, Vec<ResolvedEvent>)> = by_machine.into_iter().collect();
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(groups)
}

/// Group baseline rows by (lowercased) machine id; preserves the per-row abort
/// on a missing deviceId (baseline treats it as a phase abort, unlike delta).
fn group_baseline_rows(rows: &[VulnRow]) -> Result<Vec<(String, Vec<usize>)>> {
    let mut by_machine: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, row) in rows.iter().enumerate() {
        let occ = row
            .occurrence()
            .ok_or_else(|| SyncError::Abort("baseline row missing deviceId".into()))?;
        by_machine
            .entry(occ.machine_id.to_lowercase())
            .or_default()
            .push(i);
    }
    let mut groups: Vec<(String, Vec<usize>)> = by_machine.into_iter().collect();
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(groups)
}

fn remote_state(remote: &Option<RemoteFinding>) -> FindingState {
    match remote {
        None => FindingState::Absent,
        Some(r) if r.exceptioned => FindingState::Exceptioned,
        Some(r) => FindingState::Ordinary {
            active: r.active,
            mitigated: r.mitigated,
        },
    }
}

fn cve_link_text(cve: Option<&str>) -> String {
    fn is_standard_cve(cve: &str) -> bool {
        let mut parts = cve.split('-');
        matches!(parts.next(), Some("CVE"))
            && parts
                .next()
                .is_some_and(|year| year.len() == 4 && year.chars().all(|c| c.is_ascii_digit()))
            && parts.next().is_some_and(|number| {
                number.len() >= 4 && number.chars().all(|c| c.is_ascii_digit())
            })
            && parts.next().is_none()
    }

    match cve.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cve) if is_standard_cve(cve) => {
            format!("[{cve}](https://db.gcve.eu/vuln/{cve})")
        }
        Some(cve) => cve.to_string(),
        None => "NO-CVE".into(),
    }
}

fn build_description(
    row: &VulnRow,
    occ: &Occurrence,
    device: &str,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
) -> String {
    let mut s = String::new();
    let path_text = |paths: Option<&Vec<String>>| {
        let values = paths
            .into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|path| !path.trim().is_empty())
            .collect::<Vec<_>>();
        (!values.is_empty()).then(|| values.join(", "))
    };
    domain::desc_line(&mut s, "Source", Some("Microsoft Defender XDR"));
    domain::desc_line(&mut s, "OccurrenceKey", Some(&occ.key()));
    domain::desc_line(
        &mut s,
        "Device",
        Some(&format!(
            "[{device}](https://security.microsoft.com/machines/v2/{}/overview)",
            occ.machine_id
        )),
    );
    domain::desc_line(
        &mut s,
        "Software",
        Some(&format!(
            "{} {} {}",
            occ.vendor.clone().unwrap_or("UNKNOWN-VENDOR".into()),
            occ.name.clone().unwrap_or("UNKNOWN-SOFTWARE".into()),
            occ.version.clone().unwrap_or("UNKNOWN-VERSION".into())
        )),
    );
    domain::desc_line(&mut s, "CVE", Some(&cve_link_text(occ.cve.as_deref())));
    domain::desc_line(&mut s, "Disk Paths", path_text(row.disk_paths.as_ref()).as_deref());
    domain::desc_line(&mut s, "Registry Paths", path_text(row.registry_paths.as_ref()).as_deref());
    domain::desc_line(&mut s, "Severity", row.vulnerability_severity_level.as_deref());
    domain::desc_line(
        &mut s,
        "CVSS",
        row.cvss_score
            .and_then(|v| v.partial_cmp(&0.0).map(|_| format!("{v}")))
            .as_deref(),
    );
    domain::desc_line(&mut s, "Exploitability", row.exploitability_level.as_deref());
    domain::desc_line(&mut s, "Exploit Available", row.is_exploit_available.map(|b| b.to_string()).as_deref());
    domain::desc_line(&mut s, "First Seen", first_seen.map(domain::rfc3339_utc).as_deref());
    domain::desc_line(&mut s, "Last Seen", last_seen.map(domain::rfc3339_utc).as_deref());
    domain::desc_line(&mut s, "RBAC Group", row.rbac_group().as_deref());
    domain::desc_line(&mut s, "End of Support Status", row.end_of_support_status.as_deref());
    domain::desc_line(&mut s, "End of Support Date", row.end_of_support_date.as_deref());
    domain::desc_line(&mut s, "CVE Mitigation Status", row.cve_mitigation_status.as_deref());
    s.push_str("*--dxdds <3*\n");
    s
}

/// §4.2 "File path": disk + registry evidence joined; omitted when both absent.
fn file_path_value(row: &VulnRow) -> Option<String> {
    let values = row
        .disk_paths
        .iter()
        .chain(row.registry_paths.iter())
        .flatten()
        .map(String::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>();
    if values.is_empty() {
        return None;
    }
    // DefectDojo rejects file_path longer than 4000 chars (HTTP 400). Keep
    // whole paths up to the limit instead of chopping one mid-string; a single
    // oversized path alone is truncated on a UTF-8 boundary.
    let mut out = String::new();
    for v in &values {
        let cand = if out.is_empty() {
            (*v).to_string()
        } else {
            format!("{out}, {v}")
        };
        if cand.len() > FILE_PATH_MAX {
            if out.is_empty() {
                out.push_str(domain::truncate_utf8(v, FILE_PATH_MAX));
            }
            break;
        }
        out = cand;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn mm(id: &str) -> MachineMapping {
        MachineMapping {
            machine_id: id.into(),
            product_id: 1,
            engagement_id: 1,
            test_id: 1,
            endpoint_id: None,
            original_hostname: None,
            sanitised_hostname: "h".into(),
            os_platform: None,
            os_version: None,
            snapshot: None,
            deactivated_at: None,
        }
    }

    #[tokio::test]
    async fn sla_creation_precedes_new_device_sync_and_preserves_existing_settings() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET SLAs", r#"{"results":[{"id":90,"name":"Unrelated"}],"next":"http://mock/api/v2/sla_configurations/?offset=1"}"#),
            ("GET SLAs", r#"{"results":[{"id":10,"name":"Critical Asset","critical":999}],"next":null}"#),
            ("GET SLAs", r#"{"results":[{"id":10,"name":"Critical Asset"}],"next":null}"#),
            ("POST SLA", r#"{"id":20}"#),
            ("GET products", r#"{"results":[],"next":null}"#),
            ("GET products", r#"{"results":[],"next":null}"#),
            ("POST product", r#"{"id":1}"#),
            ("PATCH product", "{}"),
            ("GET engagements", r#"{"results":[],"next":null}"#),
            ("POST engagement", r#"{"id":2}"#),
            ("GET tests", r#"{"results":[],"next":null}"#),
            ("POST test", r#"{"id":3}"#),
            // Re-resolving existing names must never edit settings, even if different.
            ("GET SLAs", r#"{"results":[{"id":10,"name":"Critical Asset"},{"id":20,"name":"Non-Critical Asset"}],"next":null}"#),
            ("GET SLAs", r#"{"results":[{"id":10,"name":"Critical Asset"},{"id":20,"name":"Non-Critical Asset"}],"next":null}"#),
        ]);
        let mut app = test_app(&base);
        let config = SlaConfig::load(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/SLA.config.yml"))).unwrap();
        app.sla_mappings = config.ensure(&app.dojo).await.unwrap();
        let machine: Machine = serde_json::from_value(json!({"id":"m1", "deviceValue":"Normal"})).unwrap();
        app.sync_inventory("snapshot", &[machine]).await.unwrap();
        assert_eq!(config.ensure(&app.dojo).await.unwrap(), app.sla_mappings);
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 14);
        assert!(requests[..4].iter().all(|r| r.contains("/sla_configurations/")));
        assert!(requests[3].starts_with("POST /api/v2/sla_configurations/ "));
        let created: Value = serde_json::from_str(requests[3].split_once('\n').unwrap().1).unwrap();
        assert_eq!(created["name"], "Non-Critical Asset");
        assert_eq!(created["critical"], 7);
        assert_eq!(created["restart_sla_on_reactivation"], true);
        let patch: Value = serde_json::from_str(requests[7].split_once('\n').unwrap().1).unwrap();
        assert_eq!(patch, json!({"sla_configuration":20}));
        assert!(requests.iter().filter(|r| r.starts_with("PATCH")).all(|r| r.starts_with("PATCH /api/v2/products/")));
    }

    #[tokio::test]
    async fn sla_sync_updates_existing_current_and_past_devices() {
        for source in [
            None,
            Some(json!({"id":"m1", "deviceValue":"High"})),
            Some(json!({"id":"m1", "deviceValue":"High", "healthStatus":"Inactive"})),
            Some(json!({"id":"m1", "deviceValue":"High", "isExcluded":true})),
        ] {
            let (base, log) = spawn_scripted_dojo(vec![
                ("GET product", r#"{"id":1,"description":"old","business_criticality":"high","sla_configuration":99}"#),
                ("PATCH product", "{}"),
            ]);
            let mut app = test_app(&base);
            app.sla_mappings.insert("high".into(), 10);
            let mut mapping = mm("m1");
            mapping.deactivated_at = Some(Utc::now());
            app.state.machine_upsert(&mapping).unwrap();
            let machines: Vec<Machine> = source.into_iter().map(|v| serde_json::from_value(v).unwrap()).collect();
            app.sync_inventory("snapshot", &machines).await.unwrap();
            let requests = log.lock().unwrap();
            assert_eq!(requests.len(), 2);
            let patch: Value = serde_json::from_str(requests[1].split_once('\n').unwrap().1).unwrap();
            assert_eq!(patch["sla_configuration"], 10);
            assert!(patch.get("active").is_none());
            assert!(patch.get("lifecycle").is_none());
        }
    }

    #[tokio::test]
    async fn inactive_device_uses_current_value_then_retains_it_when_absent() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET", r#"{"description":"old","business_criticality":"low","sla_configuration":20}"#),
            ("PATCH", "{}"),
            ("GET", r#"{"description":"Defender inventory status: Inactive (outside active inventory)\nold\n","business_criticality":"high","sla_configuration":{"id":10}}"#),
        ]);
        let mut app = test_app(&base);
        app.sla_mappings.extend([("high".into(), 10), ("low".into(), 20)]);
        app.state.machine_upsert(&mm("m1")).unwrap();
        let machine: Machine = serde_json::from_value(json!({"id":"m1", "deviceValue":"High", "healthStatus":"Inactive"})).unwrap();
        app.sync_inventory("first", &[machine]).await.unwrap();
        app.sync_inventory("second", &[]).await.unwrap();
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 3); // No redundant SLA PATCH on replay.
        let patch: Value = serde_json::from_str(requests[1].split_once('\n').unwrap().1).unwrap();
        assert_eq!(patch["sla_configuration"], 10);
        assert_eq!(patch["business_criticality"], "high");
    }

    #[tokio::test]
    async fn unknown_current_value_does_not_use_stale_criticality_for_sla() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET", r#"{"description":"old","business_criticality":"high","sla_configuration":20}"#),
            ("PATCH", "{}"),
        ]);
        let mut app = test_app(&base);
        app.sla_mappings.insert("high".into(), 10);
        app.state.machine_upsert(&mm("m1")).unwrap();
        let machine: Machine = serde_json::from_value(json!({"id":"m1", "deviceValue":"Unknown", "healthStatus":"Inactive"})).unwrap();
        app.sync_inventory("snapshot", &[machine]).await.unwrap();
        let requests = log.lock().unwrap();
        let patch: Value = serde_json::from_str(requests[1].split_once('\n').unwrap().1).unwrap();
        assert!(patch.get("sla_configuration").is_none());
    }

    #[tokio::test]
    async fn environment_lookup_does_not_send_name_filter() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET", r#"{"results":[{"id":1,"name":"Other"}],"next":"http://mock/api/v2/development_environments/?limit=1000&offset=1000"}"#),
            ("GET", r#"{"results":[{"id":2,"name":"Development"}],"next":null}"#),
        ]);
        let app = test_app(&base);
        let id = ensure_named(&app.dojo, "environment", "development_environments/", "Development")
            .await.unwrap();
        assert_eq!(id, 2);
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| !r.contains("name=")));
    }

    #[test]
    fn findings_omit_stored_endpoint_ids_when_integration_is_disabled() {
        let (base, _) = spawn_scripted_dojo(vec![]);
        let app = test_app(&base);
        let mut machine = mm("m1");
        machine.endpoint_id = Some(99); // mapping from an older deployment
        let row: VulnRow = serde_json::from_value(json!({"deviceId":"m1"})).unwrap();
        let p = app.build_payload(&row, &row.occurrence().unwrap(), &machine, Utc::now(), None);
        for body in [
            defectdojo::create_body(&p),
            defectdojo::refresh_body(&p, false),
            defectdojo::refresh_body(&p, true),
            defectdojo::exceptioned_refresh_body(&p),
        ] {
            assert!(body.get("endpoints").is_none());
        }
    }

    #[tokio::test]
    async fn returning_machine_changes_description_not_product_lifecycle() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET", r#"{"id":1,"description":"old metadata","lifecycle":"construction"}"#),
            ("PATCH", "{}"),
        ]);
        let app = test_app(&base);
        let mut mapping = mm("m1");
        mapping.original_hostname = Some("old-host".into());
        mapping.endpoint_id = Some(99); // rename must not PATCH this legacy ID
        mapping.deactivated_at = Some(Utc::now());
        app.state.machine_upsert(&mapping).unwrap();
        let machine: Machine = serde_json::from_value(json!({"id":"m1","computerDnsName":"host"})).unwrap();
        let (summary, _) = app.sync_inventory("snapshot", &[machine]).await.unwrap();
        assert_eq!(summary.reactivated, 1);
        assert_eq!(summary.renamed, 1);
        let requests = log.lock().unwrap();
        let patches: Vec<Value> = requests.iter().filter(|r| r.starts_with("PATCH "))
            .map(|r| serde_json::from_str(r.split_once('\n').unwrap().1).unwrap()).collect();
        assert_eq!(requests.len(), 2); // Product GET + PATCH; no Endpoint request
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0]["name"], "host");
        assert!(patches[0].get("active").is_none());
        assert!(patches[0].get("lifecycle").is_none());
        assert!(patches[0]["description"].as_str().unwrap().contains("Defender inventory status: Active"));
        let saved = app.state.machine_get("m1").unwrap().unwrap();
        assert!(saved.deactivated_at.is_none());
        assert_eq!(saved.snapshot.as_deref(), Some("snapshot"));
    }

    #[tokio::test]
    async fn missing_excluded_and_unhealthy_devices_only_change_managed_status() {
        for source in [
            None,
            Some(json!({"id":"m1", "healthStatus":"Inactive"})),
            Some(json!({"id":"m1", "healthStatus":"ImpairedCommunication"})),
            Some(json!({"id":"m1", "healthStatus":"Active", "isExcluded":true})),
        ] {
            let (base, log) = spawn_scripted_dojo(vec![
                ("GET", r#"{"id":1,"description":"existing metadata","lifecycle":"production"}"#),
                ("PATCH", "{}"),
            ]);
            let app = test_app(&base);
            app.state.machine_upsert(&mm("m1")).unwrap();
            let machines: Vec<Machine> = source.into_iter().map(|v| serde_json::from_value(v).unwrap()).collect();
            let (summary, _) = app.sync_inventory("snapshot", &machines).await.unwrap();
            assert_eq!(summary.deactivated, 1);
            assert_eq!(summary.synced, 0);
            let saved = app.state.machine_get("m1").unwrap().unwrap();
            assert!(saved.deactivated_at.is_some());
            assert_eq!(saved.product_id, 1);
            assert_eq!(saved.test_id, 1);
            let requests = log.lock().unwrap();
            assert_eq!(requests.len(), 2);
            let patch: Value = serde_json::from_str(requests[1].split_once('\n').unwrap().1).unwrap();
            assert_eq!(patch, json!({"description":"Defender inventory status: Inactive (outside active inventory)\nexisting metadata\n"}));
        }
    }

    #[tokio::test]
    async fn inactive_description_is_repaired_once_without_resetting_timestamp() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET", r#"{"id":1,"description":"existing metadata"}"#),
            ("PATCH", "{}"),
            ("GET", r#"{"id":1,"description":"Defender inventory status: Inactive (outside active inventory)\nexisting metadata\n"}"#),
        ]);
        let app = test_app(&base);
        let mut mapping = mm("m1");
        let old_time = domain::parse_source_ts("2026-01-01T00:00:00Z").unwrap();
        mapping.deactivated_at = Some(old_time);
        app.state.machine_upsert(&mapping).unwrap();
        for snapshot in ["first", "second"] {
            let (summary, _) = app.sync_inventory(snapshot, &[]).await.unwrap();
            assert_eq!(summary.deactivated, 0);
        }
        assert_eq!(app.state.machine_get("m1").unwrap().unwrap().deactivated_at, Some(old_time));
        assert_eq!(log.lock().unwrap().len(), 3); // no repeated PATCH
    }

    #[tokio::test]
    async fn failed_status_patch_does_not_mark_machine_inactive() {
        // Server closes after GET: the subsequent PATCH fails without retries.
        let (base, _) = spawn_scripted_dojo(vec![("GET", r#"{"description":"old"}"#)]);
        let app = test_app(&base);
        app.state.machine_upsert(&mm("m1")).unwrap();
        assert!(app.sync_inventory("snapshot", &[]).await.is_err());
        assert!(app.state.machine_get("m1").unwrap().unwrap().deactivated_at.is_none());
    }

    #[tokio::test]
    async fn failed_eligible_machine_sync_prevents_inactive_sweep() {
        let (base, log) = spawn_scripted_dojo(vec![("GET", r#"{"description":"old"}"#)]);
        let app = test_app(&base);
        for id in ["m1", "missing"] {
            app.state.machine_upsert(&mm(id)).unwrap();
        }
        let machine: Machine = serde_json::from_value(json!({"id":"m1"})).unwrap();
        assert!(app.sync_inventory("snapshot", &[machine]).await.is_err());
        assert!(app.state.machine_get("missing").unwrap().unwrap().deactivated_at.is_none());
        assert_eq!(log.lock().unwrap().len(), 1); // sweep never fetched missing Product
    }

    #[tokio::test]
    async fn new_machine_has_managed_status_and_no_endpoint_requests() {
        let (base, log) = spawn_scripted_dojo(vec![
            ("GET products", r#"{"results":[],"next":null}"#),
            ("GET products", r#"{"results":[],"next":null}"#),
            ("POST products", r#"{"id":1}"#),
            ("GET engagements", r#"{"results":[],"next":null}"#),
            ("POST engagements", r#"{"id":2}"#),
            ("GET tests", r#"{"results":[],"next":null}"#),
            ("POST tests", r#"{"id":3}"#),
        ]);
        let app = test_app(&base);
        let machine: Machine = serde_json::from_value(json!({"id":"m1","computerDnsName":"host"})).unwrap();
        let (summary, _) = app.sync_inventory("snapshot", &[machine]).await.unwrap();
        assert_eq!(summary.synced, 1);
        let mapping = app.state.machine_get("m1").unwrap().unwrap();
        assert_eq!(mapping.endpoint_id, None);
        assert_eq!(mapping.test_id, 3);
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 7);
        let body: Value = serde_json::from_str(requests[2].split_once('\n').unwrap().1).unwrap();
        assert!(body["description"].as_str().unwrap().starts_with("Defender inventory status: Active\n"));
        assert!(body.get("active").is_none());
        assert!(body.get("lifecycle").is_none());
    }

    #[test]
    fn inventory_status_description_is_idempotent_and_bounded() {
        let original = "MachineId: m1\nHostname: host\n";
        let active = product_inventory_description(original, true);
        assert_eq!(product_inventory_description(&active, true), active);
        let inactive = product_inventory_description(&active, false);
        assert_eq!(inactive.matches("Defender inventory status:").count(), 1);
        assert!(inactive.ends_with(original));
        assert_eq!(product_inventory_description(&inactive, true), active);
        let marker = domain::ownership_marker("m1");
        let long = product_inventory_description(&format!("{}\n{marker}\n", "é".repeat(4000)), false);
        assert!(long.len() <= PRODUCT_DESCRIPTION_MAX);
        assert!(long.contains(&marker)); // truncation must not remove ownership
        assert_eq!(product_inventory_description(&long, false), long);
    }

    #[test]
    fn description_includes_raw_evidence_and_links_cve() {
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "machine-1",
            "softwareVendor": "LiteLLM",
            "softwareName": "litellm",
            "softwareVersion": "1.0.0",
            "cveId": "CVE-2026-59820",
            "diskPaths": ["C:\\Program Files\\litellm\\app.py", "D:\\cache"],
            "registryPaths": ["HKLM\\Software\\LiteLLM"],
            "endOfSupportStatus": "EOL",
            "endOfSupportDate": "2027-06-30T00:00:00Z",
            "cveMitigationStatus": "Mitigated"
        }))
        .unwrap();
        let occurrence = row.occurrence().unwrap();
        let description = build_description(&row, &occurrence, "host-1", None, None);

        assert!(
            description.contains("CVE: [CVE-2026-59820](https://db.gcve.eu/vuln/CVE-2026-59820)\n")
        );
        assert!(description.contains("Disk Paths: C:\\Program Files\\litellm\\app.py, D:\\cache\n"));
        assert!(description.contains("Registry Paths: HKLM\\Software\\LiteLLM\n"));
        // §4.2: device is a markdown link to the Defender XDR machine page.
        assert!(description.contains(
            "Device: [host-1](https://security.microsoft.com/machines/v2/machine-1/overview)\n"
        ));
        assert!(description.contains("End of Support Status: EOL\n"));
        assert!(description.contains("End of Support Date: 2027-06-30T00:00:00Z\n"));
        assert!(description.contains("CVE Mitigation Status: Mitigated\n"));
    }

    #[test]
    fn file_path_value_joins_disk_and_registry_evidence() {
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "machine-1",
            "diskPaths": ["C:\\a", "D:\\b"],
            "registryPaths": ["HKLM\\S\\v"]
        }))
        .unwrap();
        assert_eq!(file_path_value(&row).unwrap(), "C:\\a, D:\\b, HKLM\\S\\v");
        let none: VulnRow =
            serde_json::from_value(serde_json::json!({"deviceId": "machine-1"})).unwrap();
        assert!(file_path_value(&none).is_none());
    }

    #[test]
    fn description_omits_absent_evidence_and_links() {
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "machine-1"
        }))
        .unwrap();
        let occurrence = row.occurrence().unwrap();
        let description = build_description(&row, &occurrence, "host-1", None, None);

        assert!(description.contains("CVE: NO-CVE\n"));
        assert!(!description.contains("Disk Paths:"));
        assert!(!description.contains("Registry Paths:"));
        assert!(!description.contains("https://db.gcve.eu/vuln/"));
    }

    #[test]
    fn scoped_engagement_and_test_keys_reject_unrelated_rows() {
        assert!(engagement_matches(
            &json!({"name": "Defender", "product": 7}),
            "Defender",
            7
        ));
        assert!(!engagement_matches(
            &json!({"name": "Defender", "product": 8}),
            "Defender",
            7
        ));
        assert!(test_matches(
            &json!({"title": "Machine test", "engagement": {"id": 11}, "test_type": 3}),
            "Machine test",
            11,
            3
        ));
        assert!(!test_matches(
            &json!({"title": "Machine test", "engagement": 11, "test_type": 4}),
            "Machine test",
            11,
            3
        ));
    }

    #[test]
    fn device_resolution_policy() {
        // Direct mapping always wins.
        assert!(matches!(
            decide_resolution(Some(mm("a")), true),
            MachineResolution::Mapped(_)
        ));
        // Known to inventory but not in the active set -> skip (oracle 26), not abort.
        assert!(matches!(
            decide_resolution(None, true),
            MachineResolution::Skip("device not in active set")
        ));
        // Unknown device ids skip; hostname never enters identity resolution.
        assert!(matches!(
            decide_resolution(None, false),
            MachineResolution::Skip("unresolved device reference")
        ));
    }

    #[test]
    fn validate_event_rejects_each_malformed_case() {
        let row =
            |device: Option<&str>, id: Option<&str>, ts: Option<&str>, status: Option<&str>| {
                serde_json::from_value::<VulnRow>(serde_json::json!({
                    "deviceId": device,
                    "id": id,
                    "eventTimestamp": ts,
                    "status": status,
                    "softwareName": "openssl",
                }))
                .unwrap()
            };
        let valid = row(
            Some("m-1"),
            Some("ev-1"),
            Some("2026-07-10T03:30:05Z"),
            Some("New"),
        );
        let e = validate_event(&valid, 0).expect("valid row parses");
        assert_eq!(e.key, valid.occurrence().unwrap().key());
        assert_eq!(e.index, 0);

        let cases: Vec<(&str, VulnRow)> = vec![
            (
                "missing deviceId",
                row(
                    None,
                    Some("ev-1"),
                    Some("2026-07-10T03:30:05Z"),
                    Some("New"),
                ),
            ),
            (
                "missing event id",
                row(Some("m-1"), None, Some("2026-07-10T03:30:05Z"), Some("New")),
            ),
            (
                "missing/invalid eventTimestamp",
                row(Some("m-1"), Some("ev-1"), Some("not-a-date"), Some("New")),
            ),
            (
                "missing/unknown status",
                row(
                    Some("m-1"),
                    Some("ev-1"),
                    Some("2026-07-10T03:30:05Z"),
                    Some("Exploded"),
                ),
            ),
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
            mk("m-1", "ev-2", "2026-07-10T03:30:06Z", "Bogus"), // bad status
            mk("m-2", "ev-3", "garbage", "Fixed"),              // bad ts
            mk("", "ev-4", "2026-07-10T03:30:07Z", "New"),      // empty deviceId
        ];
        let (events, invalid) = collect_events(&rows);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, "ev-1");
        assert_eq!(invalid, 3);
    }

    #[test]
    fn finding_cache_resolves_by_key_and_id() {
        use crate::defectdojo::RemoteFinding;
        let f = |id: i64, key: Option<&str>| RemoteFinding {
            id,
            active: true,
            mitigated: false,
            exceptioned: false,
            key: key.map(String::from),
        };
        let cache =
            FindingCache::from_findings(vec![f(1, Some("k1")), f(2, Some("k2")), f(3, None)]);
        assert_eq!(cache.resolve_key("k1").unwrap().unwrap().id, 1);
        assert!(cache.resolve_key("k3").unwrap().is_none()); // absent key
        assert!(cache.resolve_key("k0").unwrap().is_none());
        assert_eq!(cache.by_id.get(&3).unwrap().id, 3); // keyless finding still id-resolvable
    }

    #[test]
    fn finding_cache_tracks_lifecycle_changes_in_both_indexes() {
        let finding = RemoteFinding {
            id: 1,
            active: true,
            mitigated: false,
            exceptioned: false,
            key: Some("k".into()),
        };
        let mut cache = FindingCache::from_findings(vec![finding]);

        cache.set_lifecycle(1, false, true);
        assert_eq!(
            remote_state(&cache.resolve_key("k").unwrap().cloned()),
            FindingState::Ordinary {
                active: false,
                mitigated: true
            }
        );
        assert!(!cache.by_id[&1].active);
        assert!(cache.by_id[&1].mitigated);
    }

    #[test]
    fn finding_cache_ambiguous_key_aborts() {
        use crate::defectdojo::RemoteFinding;
        let f = |id: i64| RemoteFinding {
            id,
            active: true,
            mitigated: false,
            exceptioned: false,
            key: Some("dup".into()),
        };
        let cache = FindingCache::from_findings(vec![f(1), f(2)]);
        assert!(matches!(cache.resolve_key("dup"), Err(SyncError::Abort(_))));
    }

    #[tokio::test]
    async fn batched_resolver_fetches_test_findings_once_and_repairs_stale_ids() {
        use crate::defectdojo::DojoClient;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use url::Url;

        // Distinct occurrences (different CVEs) so their identity keys differ.
        let mk_occ = |cve: Option<&str>| Occurrence {
            machine_id: "m-1".into(),
            vendor: None,
            name: Some("openssl".into()),
            version: None,
            cve: cve.map(str::to_string),
        };
        let occ_a = mk_occ(Some("CVE-2026-1")); // remote id 99
        let occ_b = mk_occ(Some("CVE-2026-2")); // remote id 1
        let key_a = occ_a.key();
        let key_b = occ_b.key();

        let list_body = format!(
            r#"{{"results":[{{"id":1,"test":7,"unique_id_from_tool":"{key_b}","active":true,"is_mitigated":false,"false_p":false,"out_of_scope":false,"risk_accepted":false}},{{"id":99,"test":7,"unique_id_from_tool":"{key_a}","active":true,"is_mitigated":false,"false_p":false,"out_of_scope":false,"risk_accepted":false}}],"next":null}}"#
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&hits);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let server = std::thread::spawn(move || {
            // Serve until the two expected requests arrive (or a deadline passes)
            // so join() below can never hang; assertions catch wrong counts.
            while seen.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => panic!("accept failed: {e}"),
                };
                let mut request = [0; 8192];
                let size = stream.read(&mut request).unwrap();
                let req = String::from_utf8_lossy(&request[..size]);
                let method = req.split_whitespace().next().unwrap().to_string();
                let path = req.split_whitespace().nth(1).unwrap().to_string();
                seen.lock().unwrap().push(format!("{method} {path}"));
                let (status, body) = if path.starts_with("/api/v2/findings/555/") {
                    // §5.6 repair: the stored id is gone server-side.
                    ("404 Not Found", r#"{"detail":"Not found."}"#.to_string())
                } else if path.starts_with("/api/v2/findings/?") {
                    // findings/?test=7 list: two findings, one per key.
                    ("200 OK", list_body.clone())
                } else {
                    panic!("unexpected request: {method} {path}");
                };
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        });

        let base = Url::parse(&format!("http://{addr}")).unwrap();
        let mut vars: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        vars.insert("DEFENDER_TENANT_ID".into(), "t".into());
        vars.insert("DEFENDER_CLIENT_ID".into(), "c".into());
        vars.insert("DEFENDER_CLIENT_SECRET".into(), "s".into());
        vars.insert("DD_URL".into(), base.as_str().into());
        vars.insert("DD_API_TOKEN".into(), "tok".into());
        let cfg = Config::from_map(&vars).unwrap();
        let dojo = DojoClient::new(reqwest::Client::new(), &cfg);
        let state = State::open_in_memory().unwrap();
        let defender = DefenderClient::new(reqwest::Client::new(), &cfg); // never awaited in this test
        let app = App {
            cfg,
            state,
            defender,
            dojo,
            product_type_id: 1,
            test_type_id: 1,
            environment_id: 1,
            sla_mappings: Default::default(),
        };
        let machine = MachineMapping {
            machine_id: "m-1".into(),
            product_id: 1,
            engagement_id: 1,
            test_id: 7,
            endpoint_id: None,
            original_hostname: None,
            sanitised_hostname: "h".into(),
            os_platform: None,
            os_version: None,
            snapshot: None,
            deactivated_at: None,
        };
        app.state.machine_upsert(&machine).unwrap();
        // Stored id 555 is NOT in the snapshot: forces the §5.6 repair GET.
        app.state.finding_upsert_many(&[(key_a.clone(), occ_a.clone(), Some(555))]).unwrap();

        let cache = FindingCache::from_findings(app.dojo.find_findings_by_test(7).await.unwrap());
        let mut pending = PendingFindings::default();

        // Repair path: 404 for 555 -> mapping dropped -> re-resolved from cache to 99.
        let r1 = app.resolve_remote_batched(&occ_a, &cache, &mut pending).await.unwrap();
        assert_eq!(r1.unwrap().id, 99);
        pending.flush(&app.state).unwrap();
        assert_eq!(
            app.state.finding_get(&key_a).unwrap().unwrap().finding_id,
            Some(99)
        );
        // Cache hit for an unresolvable-by-id key: no network call at all.
        let r2 = app.resolve_remote_batched(&occ_b, &cache, &mut pending).await.unwrap();
        assert_eq!(r2.unwrap().id, 1);

        server.join().unwrap();
        let calls = hits.lock().unwrap();
        // Exactly one list fetch for two resolutions, plus exactly one repair GET.
        assert_eq!(
            calls.iter().filter(|c| c.contains("findings/?")).count(),
            1,
            "list should be fetched once: {calls:?}"
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.contains("/findings/555/"))
                .count(),
            1,
            "exactly one repair GET: {calls:?}"
        );
    }

    #[test]
    fn partition_groups_events_by_machine_preserving_order() {
        use chrono::TimeZone;
        let row = |mid: &str| {
            serde_json::from_value::<VulnRow>(serde_json::json!({ "deviceId": mid })).unwrap()
        };
        let rows = vec![row("B"), row("a"), row("B")];
        let ts = Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 5).unwrap();
        let ev = |i: usize, id: &str| ResolvedEvent {
            event_index: i,
            status: Status::New,
            rbac_move: false,
            tuple: (ts, id.into(), "New".into()),
        };
        let groups = partition_resolved_events(vec![ev(0, "1"), ev(1, "2"), ev(2, "3")], &rows).unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "a"); // sorted by machine id
        assert_eq!(groups[0].1.len(), 1);
        assert_eq!(groups[1].0, "b");
        assert_eq!(
            groups[1].1.iter().map(|r| r.event_index).collect::<Vec<_>>(),
            vec![0, 2], // per-machine order preserved
        );
    }

    // ---- unified pipeline (apply_occurrence) ---------------------------------

    /// Scripted mock: answers each connection in script order with the canned
    /// body (POST → 201, everything else → 200). Returns the base URL and a log
    /// of request lines + bodies (no headers). An empty script exits immediately.
    fn spawn_scripted_dojo(
        script: Vec<(&'static str, &'static str)>,
    ) -> (url::Url, Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            for (_, body) in script {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end().to_string();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    assert_ne!(reader.read_line(&mut header).unwrap(), 0);
                    if header == "\r\n" { break; }
                    if let Some((key, value)) = header.split_once(':') {
                        if key.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse::<usize>().unwrap();
                        }
                    }
                }
                let mut request_body = vec![0; length];
                reader.read_exact(&mut request_body).unwrap();
                drop(reader);
                log2.lock().unwrap().push(format!("{line}\n{}", String::from_utf8(request_body).unwrap()));
                let status = if line.starts_with("POST ") { "201 Created" } else { "200 OK" };
                // A stable placeholder lets scripts supply paginated links.
                let payload = body.replace("http://mock", &format!("http://{addr}"));
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
                .unwrap();
            }
        });
        (url::Url::parse(&format!("http://{addr}")).unwrap(), log)
    }

    /// App wired to an in-memory state and the given mock Dojo origin.
    fn test_app(dojo_base: &url::Url) -> App {
        use crate::config::Config;
        let mut vars = std::collections::HashMap::new();
        vars.insert("DEFENDER_TENANT_ID".to_string(), "t".to_string());
        vars.insert("DEFENDER_CLIENT_ID".to_string(), "c".to_string());
        vars.insert("DEFENDER_CLIENT_SECRET".to_string(), "s".to_string());
        vars.insert("DD_URL".to_string(), dojo_base.as_str().to_string());
        vars.insert("DD_API_TOKEN".to_string(), "token".to_string());
        vars.insert("HTTP_MAX_ATTEMPTS".into(), "1".into());
        let cfg = Config::from_map(&vars).unwrap();
        let state = State::open_in_memory().unwrap();
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3)).build().unwrap();
        App {
            defender: DefenderClient::new(http.clone(), &cfg),
            dojo: DojoClient::new(http, &cfg),
            cfg,
            state,
            product_type_id: 1,
            test_type_id: 3,
            environment_id: 1,
            sla_mappings: Default::default(),
        }
    }

    #[tokio::test]
    async fn apply_occurrence_creates_then_refreshes_via_cache() {
        let script = vec![
            // cache build: no findings yet
            (
                "GET /api/v2/findings/?limit=100&test=1",
                r#"{"results":[],"next":null}"#,
            ),
            // create
            ("POST /api/v2/findings/", r#"{"id":77}"#),
            // refresh after the cache already holds 77
            ("PATCH /api/v2/findings/77/", "{}"),
        ];
        let (base, log) = spawn_scripted_dojo(script);
        let app = test_app(&base);
        app.state.machine_upsert(&mm("m1")).unwrap();
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m1", "softwareName": "openssl", "status": "New",
            "eventTimestamp": "2026-07-10T03:30:05Z", "id": "ev1"
        }))
        .unwrap();
        let occ = row.occurrence().unwrap();
        let key = occ.key();
        let now = Utc::now();
        let mut caches = HashMap::new();
        let mut pending = PendingFindings::default();

        let o1 = app
            .apply_occurrence(&row, &occ, Status::New, Some(now), None, &mm("m1"), &mut caches, &mut pending, now)
            .await
            .unwrap();
        assert_eq!(o1, EventOutcome::Created);
        pending.flush(&app.state).unwrap();
        assert_eq!(app.state.finding_get(&key).unwrap().unwrap().finding_id, Some(77));

        let o2 = app
            .apply_occurrence(&row, &occ, Status::New, Some(now), None, &mm("m1"), &mut caches, &mut pending, now)
            .await
            .unwrap();
        assert_eq!(o2, EventOutcome::Refreshed);

        let reqs = log.lock().unwrap();
        assert_eq!(
            reqs.iter().filter(|l| l.starts_with("GET ")).count(),
            1,
            "cache build must happen once per test: {reqs:?}"
        );
        assert_eq!(reqs.iter().filter(|l| l.starts_with("POST ")).count(), 1);
        assert_eq!(reqs.iter().filter(|l| l.starts_with("PATCH ")).count(), 1);
    }

    #[tokio::test]
    async fn apply_occurrence_uses_same_run_lifecycle_state() {
        let script = vec![
            ("PATCH /api/v2/findings/77/", "{}"),
            ("PATCH /api/v2/findings/77/", "{}"),
            ("PATCH /api/v2/findings/77/", "{}"),
        ];
        let (base, _) = spawn_scripted_dojo(script);
        let app = test_app(&base);
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m1", "softwareName": "openssl"
        }))
        .unwrap();
        let occ = row.occurrence().unwrap();
        let key = occ.key();
        let finding = RemoteFinding {
            id: 77,
            active: true,
            mitigated: false,
            exceptioned: false,
            key: Some(key.clone()),
        };
        let mut caches = HashMap::from([(1, FindingCache::from_findings(vec![finding]))]);
        let mut pending = PendingFindings::default();
        let now = Utc::now();

        let mut outcomes = Vec::new();
        for status in [Status::New, Status::Fixed, Status::New] {
            outcomes.push(
                app.apply_occurrence(
                    &row,
                    &occ,
                    status,
                    Some(now),
                    None,
                    &mm("m1"),
                    &mut caches,
                    &mut pending,
                    now,
                )
                .await
                .unwrap(),
            );
        }

        assert_eq!(
            outcomes,
            [
                EventOutcome::Refreshed,
                EventOutcome::Mitigated,
                EventOutcome::Reopened
            ]
        );
    }

    #[tokio::test]
    async fn apply_occurrence_dedups_stale_without_http() {
        use chrono::TimeZone;
        let (base, log) = spawn_scripted_dojo(vec![]);
        let app = test_app(&base);
        app.state.machine_upsert(&mm("m1")).unwrap();
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m1", "softwareName": "openssl", "status": "New",
            "eventTimestamp": "2026-07-10T03:30:05Z", "id": "ev1"
        }))
        .unwrap();
        let occ = row.occurrence().unwrap();
        let ts = Utc.with_ymd_and_hms(2026, 7, 10, 3, 30, 6).unwrap();
        // Stored watermark is newer than the event tuple -> stale.
        app.state
            .commit_delta(
                None,
                Utc::now(),
                &[Watermark {
                    occ: occ.clone(),
                    tuple: (ts + chrono::Duration::seconds(1), "ev0".into(), "New".into()),
                }],
            )
            .unwrap();
        let mut caches = HashMap::new();
        let mut pending = PendingFindings::default();
        let tuple = (ts, "ev1".into(), "New".into());
        let o = app
            .apply_occurrence(&row, &occ, Status::New, Some(ts), Some(&tuple), &mm("m1"), &mut caches, &mut pending, ts)
            .await
            .unwrap();
        assert_eq!(o, EventOutcome::Dedup);
        assert!(log.lock().unwrap().is_empty(), "no HTTP calls expected for a stale event");
    }

    #[test]
    fn product_metadata_updates_only_changed_criticality() {
        assert_eq!(
            product_metadata_patch(&json!({"business_criticality": "low"}), &[], Some("high")),
            json!({"business_criticality": "high"})
        );
        assert_eq!(
            product_metadata_patch(&json!({"business_criticality": "high"}), &[], Some("high")),
            json!({})
        );
    }

    #[test]
    fn additive_tags_preserve_existing_and_skip_unchanged() {
        assert_eq!(
            product_metadata_patch(
                &json!({"tags": ["manual", "production"]}),
                &["production".into(), "critical".into()],
                None
            ),
            json!({"tags": ["manual", "production", "critical"]})
        );
        assert_eq!(
            product_metadata_patch(
                &json!({"tags": ["manual", "production"]}),
                &["production".into()],
                None
            ),
            json!({})
        );
    }

    #[test]
    fn file_path_value_caps_at_whole_paths() {
        // 900-char paths: four joined fit under the limit (4*900 + 3*2 = 3606),
        // five do not (4508) — the list must stop at the last whole path.
        let path = format!("C:\\{}", "x".repeat(897));
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "machine-1",
            "diskPaths": [path.clone(), path.clone(), path.clone(), path.clone(), path.clone(), path.clone()],
        }))
        .unwrap();
        let fp = file_path_value(&row).unwrap();
        assert!(fp.len() <= FILE_PATH_MAX);
        assert_eq!(fp.matches(&path).count(), 4);
    }

    #[test]
    fn file_path_value_truncates_single_oversized_path() {
        let big = format!("C:\\{}", "y".repeat(5000));
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "machine-1",
            "diskPaths": [big, "D:\\ok"],
        }))
        .unwrap();
        let fp = file_path_value(&row).unwrap();
        assert_eq!(fp.len(), FILE_PATH_MAX);
        assert!(!fp.contains("D:\\ok"), "later paths must not follow a truncated one");
    }
}
