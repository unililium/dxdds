//! §3 DefectDojo API v2 client: Token auth, DRF pagination safety, scoped
//! natural-key resolution-then-create with post-failure reconciliation (§3.5),
//! 404 repair signal, protocol/HTML detection, Finding payload builders.

use reqwest::header::AUTHORIZATION;
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use tracing::warn;
use url::Url;

use crate::config::Config;
use crate::error::{Result, SyncError};
use crate::http;

#[derive(Clone)]
pub struct DojoClient {
    http: Client,
    base: Url,
    token: SecretString,
    max_attempts: u32,
    max_pages: u32,
    page_size: u32,
    /// Enabled at startup only when the schema advertises the entire legacy
    /// Endpoint contract, including associations on Finding POST and PATCH.
    legacy_endpoints: bool,
}

#[derive(Debug, Clone)]
pub struct RemoteFinding {
    pub id: i64,
    pub active: bool,
    pub mitigated: bool,
    pub exceptioned: bool,
    /// unique_id_from_tool, when the API provides it (natural-key matching).
    pub key: Option<String>,
}

/// §3.5 scoped natural key for a Finding: (test, unique_id_from_tool).
/// Checked client-side because server-side filters are best-effort (§3.2).
fn finding_matches(v: &Value, test_id: i64, key: &str) -> bool {
    v.get("test").and_then(Value::as_i64) == Some(test_id)
        && v.get("unique_id_from_tool").and_then(Value::as_str) == Some(key)
}

impl RemoteFinding {
    fn from_value(v: &Value) -> Result<RemoteFinding> {
        let id = v
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| SyncError::Protocol("finding object missing id".into()))?;
        let b = |k: &str| {
            v.get(k)
                .and_then(Value::as_bool)
                .ok_or_else(|| SyncError::Protocol(format!("finding object missing boolean {k}")))
        };
        let key = v
            .get("unique_id_from_tool")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .ok_or_else(|| SyncError::Protocol("finding object missing natural key".into()))?;
        let active = b("active")?;
        let mitigated = b("is_mitigated")?;
        let false_p = b("false_p")?;
        let out_of_scope = b("out_of_scope")?;
        let risk_accepted = b("risk_accepted")?;
        Ok(RemoteFinding {
            id,
            active,
            mitigated,
            exceptioned: false_p || out_of_scope || risk_accepted,
            key: Some(key.to_string()),
        })
    }
}

/// Fields the synchroniser builds for a Finding payload (§4.2).
pub struct FindingPayload {
    pub key: String,
    pub title: String,
    pub severity: &'static str,
    pub numerical: &'static str,
    pub date: String,
    pub description: String,
    pub mitigation: Option<String>,
    pub component_name: Option<String>,
    pub component_version: Option<String>,
    pub cve: Option<String>,
    pub verified: bool,
    pub known_exploited: bool,
    pub file_path: Option<String>,
    pub test_id: i64,
    pub endpoint_id: Option<i64>,
    pub test_type_id: i64,
}

fn descriptive(p: &FindingPayload, with_mitigation: bool) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("title".into(), json!(p.title));
    m.insert("description".into(), json!(p.description));
    m.insert("severity".into(), json!(p.severity));
    m.insert("numerical_severity".into(), json!(p.numerical));
    if let Some(c) = &p.component_name {
        m.insert("component_name".into(), json!(c));
    }
    if let Some(c) = &p.component_version {
        m.insert("component_version".into(), json!(c));
    }
    if let Some(cve) = &p.cve {
        m.insert(
            "vulnerability_ids".into(),
            json!([{"vulnerability_id": cve}]),
        );
    }
    if let Some(fp) = &p.file_path {
        m.insert("file_path".into(), json!(fp));
    }
    if let Some(eid) = p.endpoint_id {
        m.insert("endpoints".into(), json!([eid]));
    }
    if with_mitigation {
        if let Some(mt) = &p.mitigation {
            m.insert("mitigation".into(), json!(mt));
        }
    }
    m
}

pub fn create_body(p: &FindingPayload) -> Value {
    let mut m = descriptive(p, true);
    m.insert("date".into(), json!(p.date));
    m.insert("unique_id_from_tool".into(), json!(p.key));
    m.insert("found_by".into(), json!([p.test_type_id]));
    m.insert("static_finding".into(), json!(false));
    m.insert("dynamic_finding".into(), json!(false));
    m.insert("test".into(), json!(p.test_id));
    m.insert("active".into(), json!(true));
    m.insert("is_mitigated".into(), json!(false));
    m.insert("verified".into(), json!(p.verified));
    m.insert("known_exploited".into(), json!(p.known_exploited));
    Value::Object(m)
}

/// Refresh in place (active stable) or reopen (ordinary inactive/mitigated).
pub fn refresh_body(p: &FindingPayload, reopen: bool) -> Value {
    let mut m = descriptive(p, true);
    m.insert("verified".into(), json!(p.verified));
    m.insert("known_exploited".into(), json!(p.known_exploited));
    if reopen {
        m.insert("active".into(), json!(true));
        m.insert("is_mitigated".into(), json!(false));
    }
    Value::Object(m)
}

/// §5.3 exceptioned refresh: descriptive/component/reference/severity only.
/// Lifecycle, verified, and all exception flags omitted.
pub fn exceptioned_refresh_body(p: &FindingPayload) -> Value {
    Value::Object(descriptive(p, false))
}

/// §5.4 mitigate: lifecycle fields + optional mitigation guidance.
/// Exception flags are omitted by the caller's choice of this body.
/// `mitigated` (the timestamp) is NOT sent: editing it requires DefectDojo
/// Pro's EDITABLE_MITIGATED_DATA; community servers reject it (HTTP 400) and
/// manage the timestamp themselves.
pub fn mitigate_body(mitigation: Option<String>) -> Value {
    let mut m = Map::new();
    m.insert("active".into(), json!(false));
    m.insert("is_mitigated".into(), json!(true));
    m.insert("verified".into(), json!(false));
    if let Some(t) = mitigation {
        m.insert("mitigation".into(), json!(t));
    }
    Value::Object(m)
}

pub(crate) fn value_id(v: &Value, label: &str) -> Result<i64> {
    v.get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| SyncError::Protocol(format!("{label}: response missing numeric id")))
}

pub(crate) fn references_id(v: &Value, field: &str, id: i64) -> bool {
    v.get(field).and_then(|value| {
        value
            .as_i64()
            .or_else(|| value.get("id").and_then(Value::as_i64))
    }) == Some(id)
}

fn endpoint_matches(v: &Value, host: &str, product_id: i64) -> bool {
    v.get("host").and_then(Value::as_str) == Some(host) && references_id(v, "product", product_id)
}

fn is_product_name_conflict(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("name").and_then(Value::as_array).cloned())
        .is_some_and(|errors| {
            errors
                .iter()
                .any(|error| error.as_str() == Some("product with this name already exists."))
        })
}

type Contract = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

const CONTRACTS: &[Contract] = &[
    ("product_types", &["name"], &["name"], &[]),
    (
        "products",
        &["name", "prod_type"],
        &[
            "name",
            "description",
            "prod_type",
            "tags",
            "business_criticality",
        ],
        &[
            "name",
            "description",
            "tags",
            "business_criticality",
            "sla_configuration",
        ],
    ),
    (
        "sla_configurations",
        &[],
        &[
            "name",
            "description",
            "critical",
            "high",
            "medium",
            "low",
            "enforce_critical",
            "enforce_high",
            "enforce_medium",
            "enforce_low",
            "restart_sla_on_reactivation",
        ],
        &[],
    ),
    (
        "engagements",
        &["name", "product"],
        &["name", "product", "target_start", "target_end", "status"],
        &[],
    ),
    (
        "tests",
        &["engagement", "title"],
        &[
            "title",
            "test_type",
            "engagement",
            "environment",
            "target_start",
            "target_end",
        ],
        &[],
    ),
    ("test_types", &["name"], &["name"], &[]),
    ("development_environments", &[], &["name"], &[]),
    (
        "findings",
        &["test", "unique_id_from_tool"],
        &[
            "title",
            "description",
            "severity",
            "numerical_severity",
            "date",
            "unique_id_from_tool",
            "found_by",
            "static_finding",
            "dynamic_finding",
            "test",
            "active",
            "is_mitigated",
            "verified",
            "known_exploited",
            "component_name",
            "component_version",
            "vulnerability_ids",
            "file_path",
            "mitigation",
        ],
        &[
            "title",
            "description",
            "severity",
            "numerical_severity",
            "active",
            "is_mitigated",
            "verified",
            "known_exploited",
            "component_name",
            "component_version",
            "vulnerability_ids",
            "file_path",
            "mitigation",
        ],
    ),
];

fn resolve_ref<'a>(root: &'a Value, value: &'a Value) -> Option<&'a Value> {
    value
        .get("$ref")
        .and_then(Value::as_str)?
        .strip_prefix("#/")?
        .split('/')
        .try_fold(root, |node, part| {
            node.get(part.replace("~1", "/").replace("~0", "~"))
        })
}

fn operation<'a>(schema: &'a Value, resource: &str, method: &str) -> Option<&'a Value> {
    let collection = format!("/api/v2/{resource}/");
    let item = format!("/api/v2/{resource}/{{");
    schema
        .get("paths")?
        .as_object()?
        .iter()
        .find(|(path, _)| {
            if method == "patch" {
                path.contains(&item) && path.ends_with("}/")
            } else {
                path.ends_with(&collection)
            }
        })?
        .1
        .get(method)
}

fn schema_fields(root: &Value, schema: &Value, out: &mut HashSet<String>) {
    let schema = resolve_ref(root, schema).unwrap_or(schema);
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        out.extend(properties.keys().cloned());
    }
    for keyword in ["allOf", "oneOf", "anyOf"] {
        for part in schema
            .get(keyword)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            schema_fields(root, part, out);
        }
    }
}

fn request_fields(root: &Value, op: &Value) -> HashSet<String> {
    let schema = op
        .get("requestBody")
        .and_then(|v| resolve_ref(root, v).or(Some(v)))
        .and_then(|v| v.get("content"))
        .and_then(Value::as_object)
        .and_then(|v| v.get("application/json").or_else(|| v.values().next()))
        .and_then(|v| v.get("schema"));
    let mut fields = HashSet::new();
    if let Some(schema) = schema {
        schema_fields(root, schema, &mut fields);
    }
    fields
}

fn query_parameters(root: &Value, op: &Value) -> HashSet<String> {
    op.get("parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| resolve_ref(root, v).or(Some(v)))
        .filter(|v| v.get("in").and_then(Value::as_str) == Some("query"))
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// Legacy Endpoints are optional as a whole. A read-only compatibility API or
/// a missing Finding association field selects no-Endpoint mode, not an error.
fn supports_legacy_endpoints(schema: &Value) -> bool {
    let Some(get) = operation(schema, "endpoints", "get") else {
        return false;
    };
    let query = query_parameters(schema, get);
    let writes: &[(&str, &str, &[&str])] = &[
        ("endpoints", "post", &["host", "product"]),
        ("endpoints", "patch", &["host"]),
        ("findings", "post", &["endpoints"]),
        ("findings", "patch", &["endpoints"]),
    ];
    ["host", "product"]
        .iter()
        .all(|field| query.contains(*field))
        && writes.iter().all(|(resource, method, expected)| {
            operation(schema, resource, method).is_some_and(|op| {
                let fields = request_fields(schema, op);
                expected.iter().all(|field| fields.contains(*field))
            })
        })
}

fn validate_contracts(schema: &Value) -> Result<()> {
    let mut errors = Vec::new();
    for (resource, filters, post_fields, patch_fields) in CONTRACTS {
        let Some(get) = operation(schema, resource, "get") else {
            errors.push(format!("GET /api/v2/{resource}/ missing"));
            continue;
        };
        let query = query_parameters(schema, get);
        for filter in *filters {
            if !query.contains(*filter) {
                errors.push(format!(
                    "GET /api/v2/{resource}/ missing query filter '{filter}'"
                ));
            }
        }
        for (method, expected) in [("post", *post_fields), ("patch", *patch_fields)] {
            if expected.is_empty() {
                continue;
            }
            let Some(op) = operation(schema, resource, method) else {
                errors.push(format!(
                    "{} /api/v2/{resource}/ missing",
                    method.to_uppercase()
                ));
                continue;
            };
            let actual = request_fields(schema, op);
            for field in expected {
                if !actual.contains(*field) {
                    errors.push(format!(
                        "{} /api/v2/{resource}/ payload missing field '{field}'",
                        method.to_uppercase()
                    ));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(SyncError::Config(format!(
            "DefectDojo OpenAPI contract incompatible:\n{}",
            errors.join("\n")
        )))
    }
}

impl DojoClient {
    pub fn new(http: Client, cfg: &Config) -> Self {
        DojoClient {
            http,
            base: cfg.dd_url.clone(),
            token: cfg.dd_api_token.clone(),
            max_attempts: cfg.http_max_attempts,
            max_pages: cfg.max_pages,
            page_size: cfg.dd_page_size,
            legacy_endpoints: false,
        }
    }

    fn url(&self, path: &str) -> String {
        format!(
            "{}/api/v2/{}",
            self.base.as_str().trim_end_matches('/'),
            path
        )
    }

    fn auth(&self) -> String {
        format!("Token {}", self.token.expose_secret())
    }

    async fn get_json(&self, url: &str, label: &str) -> Result<Value> {
        let auth = self.auth();
        let resp = http::send_with_retry("defectdojo", self.max_attempts, || {
            self.http
                .get(url)
                .header(AUTHORIZATION, &auth)
                .header(reqwest::header::ACCEPT, "application/json")
        })
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(format!("GET {label}: 404")));
        }
        if !status.is_success() {
            return Err(SyncError::DefectDojo(format!(
                "GET {label} failed: HTTP {}",
                status.as_u16()
            )));
        }
        http::json_body(resp, label).await
    }

    pub async fn check_auth(&self) -> Result<()> {
        self.get_json(
            &format!("{}?limit=1", self.url("product_types/")),
            "product_types",
        )
        .await
        .map(|_| ())
    }

    /// Validate mandatory contracts and select optional Endpoint support before
    /// provisioning. Permission failures later are errors, not feature detection.
    pub async fn validate_schema(&mut self) -> Result<()> {
        let schema = self
            .get_json(&self.url("oa3/schema/"), "OpenAPI schema")
            .await?;
        validate_contracts(&schema)?;
        self.legacy_endpoints = supports_legacy_endpoints(&schema);
        if !self.legacy_endpoints {
            warn!("Legacy Endpoint integration disabled by schema: skipping Endpoint writes and Finding endpoint associations; Locations integration is deferred");
        }
        Ok(())
    }

    /// Ignore even pre-existing mapping IDs when Endpoint integration is off.
    pub fn endpoint_id(&self, stored: Option<i64>) -> Option<i64> {
        stored.filter(|_| self.legacy_endpoints)
    }

    /// §3.4 DRF pagination: all pages consumed unless uniqueness contract holds.
    pub async fn list_all(&self, path: &str, params: &[(&str, String)]) -> Result<Vec<Value>> {
        let mut url = Url::parse(&self.url(path))
            .map_err(|e| SyncError::Protocol(format!("bad DefectDojo URL: {e}")))?;
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in params {
                qp.append_pair(k, v);
            }
            qp.append_pair("limit", &self.page_size.to_string());
        }
        let mut seen = HashSet::new();
        seen.insert(url.as_str().to_string());
        let mut out = Vec::new();
        let mut current = url.as_str().to_string();
        for _ in 0..self.max_pages {
            let v = self.get_json(&current, path).await?;
            let (results, next) = http::paged_results(&v, "results", "next", path)?;
            out.extend(results.iter().cloned());
            match next {
                Some(next) => {
                    current = http::validate_next_link(next, &self.base, &mut seen)?
                        .as_str()
                        .to_string();
                }
                None => return Ok(out),
            }
        }
        Err(SyncError::Abort(format!(
            "DefectDojo pagination cap reached for {path}"
        )))
    }

    /// §3.5 lookup-then-create with post-failure natural-key reconciliation.
    /// `owned` filters candidate matches so name collisions are never adopted
    /// wrongly (§3.6). After a transient POST failure, re-resolves before any
    /// retry, never issuing a duplicate create (oracle 48).
    pub async fn lookup_or_create<F>(
        &self,
        label: &str,
        path: &str,
        params: &[(&str, String)],
        body: &Value,
        owned: F,
    ) -> Result<i64>
    where
        F: Fn(&Value) -> bool,
    {
        let all = self.list_all(path, params).await?;
        let matches: Vec<&Value> = all.iter().filter(|v| owned(v)).collect();
        match matches.len() {
            1 => return value_id(matches[0], label),
            n if n > 1 => {
                return Err(SyncError::Abort(format!(
                    "ambiguous {label} lookup: {n} matching objects"
                ))); // §3.5
            }
            _ => {}
        }
        self.post_with_reconciliation(label, path, params, body, &owned)
            .await
    }

    pub(crate) async fn post_with_reconciliation<F>(
        &self,
        label: &str,
        path: &str,
        params: &[(&str, String)],
        body: &Value,
        owned: &F,
    ) -> Result<i64>
    where
        F: Fn(&Value) -> bool,
    {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self.post_once(path, body).await {
                Ok(v) => return value_id(&v, label),
                Err(SyncError::Transient(_)) if attempt < self.max_attempts => {
                    tokio::time::sleep(http::backoff_delay(attempt)).await;
                    let all = self.list_all(path, params).await?;
                    let matches: Vec<&Value> = all.iter().filter(|v| owned(v)).collect();
                    match matches.len() {
                        1 => return value_id(matches[0], label),
                        0 => continue,
                        n => {
                            return Err(SyncError::Abort(format!(
                                "ambiguous {label} after retry: {n} matching objects"
                            )))
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Single POST attempt. Transient failures surface as `Transient` so the
    /// caller reconciles before retrying (§8.3).
    async fn post_once(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = match self
            .http
            .post(self.url(path))
            .header(AUTHORIZATION, self.auth())
            .json(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_timeout() || e.is_connect() || e.is_request() => {
                return Err(SyncError::Transient(format!(
                    "POST {path}: transport error"
                )))
            }
            Err(e) => return Err(SyncError::from(e)),
        };
        let status = resp.status().as_u16();
        if http::retryable_status(status) {
            return Err(SyncError::Transient(format!("POST {path}: HTTP {status}")));
        }
        if !(200..300).contains(&status) {
            if status == reqwest::StatusCode::BAD_REQUEST.as_u16()
                && path == "products/"
                && is_product_name_conflict(&resp.text().await.unwrap_or_default())
            {
                return Err(SyncError::ProductNameConflict);
            }
            let message = format!("POST {path} failed: HTTP {status}");
            return Err(if status == reqwest::StatusCode::FORBIDDEN.as_u16() {
                SyncError::Forbidden(message)
            } else {
                SyncError::DefectDojo(message)
            });
        }
        http::json_body(resp, path).await
    }

    /// Idempotent PATCH (retryable). 404 surfaced as `NotFound` for repair (§5.6).
    pub async fn patch(&self, path: &str, body: &Value) -> Result<()> {
        let auth = self.auth();
        let url = self.url(path);
        let resp = http::send_with_retry("defectdojo", self.max_attempts, || {
            self.http
                .patch(&url)
                .header(AUTHORIZATION, &auth)
                .json(body)
        })
        .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(SyncError::NotFound(format!("PATCH {path}: 404")));
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::BAD_REQUEST
                && path.starts_with("products/")
                && body.get("name").is_some()
                && is_product_name_conflict(&text)
            {
                return Err(SyncError::ProductNameConflict);
            }
            return Err(SyncError::DefectDojo(format!(
                "PATCH {path} failed: HTTP {}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    /// Resolve-or-create only when startup confirmed legacy Endpoint support.
    pub async fn create_endpoint(&self, host: &str, product_id: i64) -> Result<Option<i64>> {
        if !self.legacy_endpoints {
            return Ok(None);
        }
        let params = [
            ("host", host.to_string()),
            ("product", product_id.to_string()),
        ];
        let body = json!({ "host": host, "product": product_id });
        self.lookup_or_create("endpoint", "endpoints/", &params, &body, |v| {
            endpoint_matches(v, host, product_id)
        })
        .await
        .map(Some)
    }

    /// §7.5 rename: no-op in no-Endpoint mode, including old stored IDs.
    pub async fn patch_endpoint_host(&self, endpoint_id: i64, host: &str) -> Result<()> {
        if !self.legacy_endpoints {
            return Ok(());
        }
        self.patch(
            &format!("endpoints/{}/", endpoint_id),
            &json!({ "host": host }),
        )
        .await
    }

    pub async fn get_product(&self, id: i64) -> Result<Value> {
        self.get_json(&self.url(&format!("products/{id}/")), "product")
            .await
    }

    pub async fn get_finding(&self, id: i64) -> Result<RemoteFinding> {
        let v = self
            .get_json(&self.url(&format!("findings/{id}/")), "finding")
            .await?;
        RemoteFinding::from_value(&v)
    }

    /// All Findings for one Test. Re-scoped client-side on the test id because
    /// server-side filters are best-effort (§3.2). Caller matches keys in memory.
    pub async fn find_findings_by_test(&self, test_id: i64) -> Result<Vec<RemoteFinding>> {
        let rows = self
            .list_all("findings/", &[("test", test_id.to_string())])
            .await?;
        rows.iter()
            .filter(|v| v.get("test").and_then(Value::as_i64) == Some(test_id))
            .map(RemoteFinding::from_value)
            .collect()
    }

    /// Create after the caller's scoped lookup proved absence; reconcile only
    /// after a transient POST failure before retrying.
    pub async fn create_finding(&self, test_id: i64, key: &str, body: &Value) -> Result<i64> {
        let params = vec![
            ("test", test_id.to_string()),
            ("unique_id_from_tool", key.to_string()),
        ];
        self.post_with_reconciliation("finding", "findings/", &params, body, &|v| {
            finding_matches(v, test_id, key)
        })
        .await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{spawn_scripted_dojo, test_config, test_http};
    use serde_json::json;

    fn deployed_schema() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/defectdojo-3.1.101.json")).unwrap()
    }

    /// The captured fixture predates SLA sync and omits the SLA contracts.
    /// Supplement it synthetically rather than claiming these were captured.
    fn with_sla_schema(mut schema: Value) -> Value {
        let fields = CONTRACTS
            .iter()
            .find(|c| c.0 == "sla_configurations")
            .unwrap()
            .2;
        let properties: Map<String, Value> =
            fields.iter().map(|f| ((*f).into(), json!({}))).collect();
        schema["paths"]["/api/v2/sla_configurations/"] = json!({
            "get": {},
            "post": {"requestBody": {"content": {"application/json": {"schema": {"properties": properties}}}}}
        });
        schema["components"]["schemas"]["PatchedProductRequest"]["properties"]
            ["sla_configuration"] = json!({"type": "integer"});
        schema
    }

    /// Synthetic legacy variant; the deployed fixture itself stays unchanged.
    fn legacy_schema() -> Value {
        let mut schema = with_sla_schema(deployed_schema());
        schema["paths"]["/api/v2/endpoints/"]["post"] = json!({
            "requestBody": {"content": {"application/json": {"schema": {
                "properties": {"host": {"type":"string"}, "product": {"type":"integer"}}
            }}}}
        });
        schema["paths"]["/api/v2/endpoints/{id}/"]["patch"] = json!({
            "requestBody": {"content": {"application/json": {"schema": {
                "properties": {"host": {"type":"string"}}
            }}}}
        });
        schema["components"]["schemas"]["FindingCreateRequest"]["properties"]["endpoints"] =
            json!({"type":"array", "items":{"type":"integer"}});
        schema
    }

    #[test]
    fn deployed_schema_allows_sync_without_legacy_endpoints() {
        assert!(validate_contracts(&deployed_schema()).is_err());
        let schema = with_sla_schema(deployed_schema());
        validate_contracts(&schema).unwrap();
        assert!(!supports_legacy_endpoints(&schema));
        // Required Finding fields remain strict, even with optional Endpoints off.
        for model in ["FindingCreateRequest", "PatchedFindingRequest"] {
            let mut broken = schema.clone();
            broken["components"]["schemas"][model]["properties"]
                .as_object_mut()
                .unwrap()
                .remove("active");
            assert!(validate_contracts(&broken)
                .unwrap_err()
                .to_string()
                .contains("missing field 'active'"));
        }
    }

    #[test]
    fn endpoint_support_requires_both_writes_and_both_finding_associations() {
        let schema = legacy_schema();
        validate_contracts(&schema).unwrap();
        assert!(supports_legacy_endpoints(&schema));
        for (path, method) in [
            ("/api/v2/endpoints/", "post"),
            ("/api/v2/endpoints/{id}/", "patch"),
        ] {
            let mut partial = schema.clone();
            partial["paths"][path]
                .as_object_mut()
                .unwrap()
                .remove(method);
            assert!(!supports_legacy_endpoints(&partial));
        }
        for model in ["FindingCreateRequest", "PatchedFindingRequest"] {
            let mut partial = schema.clone();
            partial["components"]["schemas"][model]["properties"]
                .as_object_mut()
                .unwrap()
                .remove("endpoints");
            assert!(!supports_legacy_endpoints(&partial));
        }
    }

    #[tokio::test]
    async fn startup_schema_selects_endpoint_mode_for_all_clones() {
        for (schema, enabled) in [
            (with_sla_schema(deployed_schema()), false),
            (legacy_schema(), true),
        ] {
            let (base, log) = spawn_scripted_dojo(vec![(200, &schema.to_string())]);
            let mut client = DojoClient::new(test_http(), &test_config(&base));
            assert_eq!(client.endpoint_id(Some(99)), None); // safe before validation
            client.validate_schema().await.unwrap();
            {
                let requests = log.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert!(requests[0].starts_with("GET /api/v2/oa3/schema/ "));
            }
            let clone = client.clone();
            assert_eq!(clone.endpoint_id(Some(99)), enabled.then_some(99));
            if !enabled {
                assert_eq!(clone.create_endpoint("host", 1).await.unwrap(), None);
                clone.patch_endpoint_host(99, "renamed-host").await.unwrap();
            }
        }
    }

    #[test]
    fn openapi_contract_validation_checks_filters_and_payloads() {
        let mut paths = serde_json::Map::new();
        let mut schemas = serde_json::Map::new();
        for (resource, filters, post_fields, patch_fields) in CONTRACTS {
            let parameters: Vec<Value> = filters
                .iter()
                .map(|name| json!({"in": "query", "name": name}))
                .collect();
            let request = || json!({"requestBody": {"content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/{resource}")}}}}});
            paths.insert(
                format!("/api/v2/{resource}/"),
                json!({"get": {"parameters": parameters}, "post": request()}),
            );
            paths.insert(
                format!("/api/v2/{resource}/{{id}}/"),
                json!({"patch": request()}),
            );
            let properties: serde_json::Map<String, Value> = post_fields
                .iter()
                .chain(patch_fields.iter())
                .map(|field| ((*field).to_string(), json!({})))
                .collect();
            schemas.insert(resource.to_string(), json!({"properties": properties}));
        }
        let schema = json!({"paths": paths, "components": {"schemas": schemas}});
        validate_contracts(&schema).unwrap();
        let mut broken = schema;
        broken["paths"]["/api/v2/findings/"]["get"]["parameters"] = json!([]);
        let error = validate_contracts(&broken).unwrap_err().to_string();
        assert!(error.contains("missing query filter 'test'"));
        assert!(error.contains("missing query filter 'unique_id_from_tool'"));
    }

    #[tokio::test]
    async fn list_all_uses_configured_page_size() {
        let (base, log) = spawn_scripted_dojo(vec![(200, r#"{"results":[],"next":null}"#)]);
        let mut cfg = test_config(&base);
        cfg.dd_page_size = 321;
        let client = DojoClient::new(test_http(), &cfg);
        assert!(client.find_findings_by_test(7).await.unwrap().is_empty());
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /api/v2/findings/?test=7&limit=321 "));
    }

    #[tokio::test]
    async fn create_finding_posts_without_repeating_the_completed_lookup() {
        let (base, log) = spawn_scripted_dojo(vec![(201, r#"{"id":42}"#)]);
        let client = DojoClient::new(test_http(), &test_config(&base));
        let id = client
            .create_finding(7, "k1", &json!({"test": 7}))
            .await
            .unwrap();
        assert_eq!(id, 42);
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST /api/v2/findings/ "));
    }

    #[tokio::test]
    async fn only_product_rename_uniqueness_errors_are_classified_as_skippable() {
        for (status, path, request, response, conflict) in [
            (
                400,
                "products/478/",
                json!({"name":"duplicate"}),
                r#"{"name":["product with this name already exists."]}"#,
                true,
            ),
            (
                400,
                "products/478/",
                json!({"name":"duplicate"}),
                r#"{"name":["This field may not be blank."]}"#,
                false,
            ),
            (
                400,
                "products/478/",
                json!({"description":"new"}),
                r#"{"name":["product with this name already exists."]}"#,
                false,
            ),
            (
                403,
                "products/478/",
                json!({"name":"duplicate"}),
                r#"{"name":["product with this name already exists."]}"#,
                false,
            ),
            (
                400,
                "findings/478/",
                json!({"name":"duplicate"}),
                r#"{"name":["product with this name already exists."]}"#,
                false,
            ),
        ] {
            let (base, _) = spawn_scripted_dojo(vec![(status, response)]);
            let client = DojoClient::new(test_http(), &test_config(&base));
            let error = client.patch(path, &request).await.unwrap_err();
            assert_eq!(matches!(error, SyncError::ProductNameConflict), conflict);
        }
    }

    #[tokio::test]
    async fn endpoint_403_is_an_error_when_schema_advertises_support() {
        let (base, log) =
            spawn_scripted_dojo(vec![(200, r#"{"results":[],"next":null}"#), (403, "")]);
        let mut client = DojoClient::new(test_http(), &test_config(&base));
        client.legacy_endpoints = true;

        assert!(matches!(
            client.create_endpoint("host", 7).await,
            Err(SyncError::Forbidden(_))
        ));
        assert!(client.legacy_endpoints);
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /api/v2/endpoints/?"));
        assert!(requests[1].starts_with("POST /api/v2/endpoints/ "));
    }

    #[test]
    fn endpoint_scoped_key_client_side() {
        assert!(endpoint_matches(
            &json!({"host": "a", "product": 7}),
            "a",
            7
        ));
        assert!(endpoint_matches(
            &json!({"host": "a", "product": {"id": 7}}),
            "a",
            7
        ));
        assert!(!endpoint_matches(
            &json!({"host": "a", "product": 8}),
            "a",
            7
        ));
        assert!(!endpoint_matches(
            &json!({"host": "b", "product": 7}),
            "a",
            7
        ));
    }

    #[test]
    fn finding_response_requires_lifecycle_exception_and_identity_fields() {
        let valid = json!({
            "id": 1,
            "unique_id_from_tool": "key",
            "active": true,
            "is_mitigated": false,
            "false_p": true,
            "out_of_scope": false,
            "risk_accepted": false
        });
        assert!(RemoteFinding::from_value(&valid).unwrap().exceptioned);
        for field in [
            "unique_id_from_tool",
            "active",
            "is_mitigated",
            "false_p",
            "out_of_scope",
            "risk_accepted",
        ] {
            let mut malformed = valid.clone();
            malformed.as_object_mut().unwrap().remove(field);
            assert!(
                RemoteFinding::from_value(&malformed).is_err(),
                "missing {field} was accepted"
            );
        }
    }

    #[tokio::test]
    async fn api_errors_do_not_include_response_contents() {
        let secret = "C:\\\\private\\\\host-evidence";
        let (base, _) = spawn_scripted_dojo(vec![(400, secret), (400, secret)]);
        let client = DojoClient::new(test_http(), &test_config(&base));
        let post_error = client
            .create_finding(7, "key", &json!({"test": 7}))
            .await
            .unwrap_err()
            .to_string();
        let patch_error = client
            .patch("findings/1/", &json!({"description": secret}))
            .await
            .unwrap_err()
            .to_string();
        assert!(!post_error.contains("host-evidence"), "{post_error}");
        assert!(!patch_error.contains("host-evidence"), "{patch_error}");
    }

    #[test]
    fn finding_scoped_key_client_side() {
        let a = json!({"id": 1, "test": 7, "unique_id_from_tool": "k1"});
        let b = json!({"id": 2, "test": 7, "unique_id_from_tool": "k2"});
        let c = json!({"id": 3, "test": 8, "unique_id_from_tool": "k1"});
        assert!(finding_matches(&a, 7, "k1"));
        assert!(!finding_matches(&b, 7, "k1")); // same test, different key
        assert!(!finding_matches(&c, 7, "k1")); // same key, different test
                                                // Missing fields never match (server ignored our filters → list rows).
        assert!(!finding_matches(&json!({"id": 4}), 7, "k1"));
    }

    fn payload(key: &str) -> FindingPayload {
        FindingPayload {
            key: key.into(),
            title: "t".into(),
            severity: "High",
            numerical: "S1",
            date: "2026-01-01".into(),
            description: "d".into(),
            mitigation: None,
            component_name: None,
            component_version: None,
            cve: None,
            verified: false,
            known_exploited: false,
            file_path: None,
            test_id: 7,
            endpoint_id: None,
            test_type_id: 3,
        }
    }

    #[test]
    fn create_body_is_dynamic_and_carries_exploit_metadata() {
        let mut p = payload("k");
        p.verified = true;
        p.known_exploited = true;
        p.file_path = Some("C:\\app\\main.py, D:\\cache".into());
        let b = create_body(&p);
        // §4.2: SAST tick removed; findings are dynamic-style imports.
        assert_eq!(b["static_finding"], false);
        assert_eq!(b["dynamic_finding"], false);
        assert_eq!(b["known_exploited"], true);
        assert_eq!(b["file_path"], "C:\\app\\main.py, D:\\cache");
    }

    #[test]
    fn refresh_body_carries_exploit_metadata_but_omits_static_flag() {
        let mut p = payload("k");
        p.known_exploited = true;
        let b = refresh_body(&p, false);
        assert_eq!(b["known_exploited"], true);
        assert!(
            b.get("static_finding").is_none(),
            "static_finding is set at creation only"
        );
    }

    #[test]
    fn reopen_body_omits_editable_mitigated_timestamp() {
        let b = refresh_body(&payload("k"), true);
        assert_eq!(b["active"], true);
        assert_eq!(b["is_mitigated"], false);
        assert!(
            b.get("mitigated").is_none(),
            "community edition rejects mitigated in PATCH (EDITABLE_MITIGATED_DATA=false)"
        );
    }

    #[test]
    fn mitigate_body_omits_editable_mitigated_timestamp() {
        let b = mitigate_body(Some("apply vendor guidance".into()));
        assert_eq!(b["active"], false);
        assert_eq!(b["is_mitigated"], true);
        assert_eq!(b["mitigation"], "apply vendor guidance");
        assert!(
            b.get("mitigated").is_none(),
            "community edition rejects mitigated in PATCH (EDITABLE_MITIGATED_DATA=false)"
        );
    }
}
