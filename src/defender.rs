//! §2 Defender client: OAuth client credentials with cached token, 401
//! forced-refresh-once, safe OData pagination (pageSize, never $top on vuln
//! exports), DTO tolerance for unknown fields.

use chrono::{DateTime, Utc};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::Url;

use tracing::debug;

use crate::config::Config;
use crate::domain::{self, Vulnerability};
use crate::error::{Result, SyncError};
use crate::http;

// Sensitive host evidence is absent from these structs. diskPaths and
// registryPaths are deserialised for the DefectDojo description, never logged.

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct Machine {
    pub id: String,
    #[serde(default)]
    pub computer_dns_name: Option<String>,
    #[serde(default)]
    pub os_platform: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub os_architecture: Option<String>,
    #[serde(default, deserialize_with = "opt_string_or_int")]
    pub os_build: Option<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub onboarding_status: Option<String>,
    #[serde(default)]
    pub managed_by: Option<String>,
    #[serde(default)]
    pub is_excluded: Option<bool>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub machine_tags: Vec<String>,
    #[serde(default)]
    pub device_value: Option<String>,
}

/// DTO tolerance (§2): Defender returns `osBuild` as a string on some tenants
/// and as an integer on others; accept both, plus null/absent.
fn opt_string_or_int<'de, D>(d: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Null => None,
        _ => None,
    })
}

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

impl Machine {
    pub fn hostname(&self) -> Option<&str> {
        self.computer_dns_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    pub fn eligible(&self) -> bool {
        self.health_status
            .as_deref()
            .is_none_or(|s| s.trim().eq_ignore_ascii_case("active"))
    }
    pub fn tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for tag in &self.machine_tags {
            let tag = tag.trim().replace(' ', "_");
            if !tag.is_empty() && !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        tags
    }
    pub fn criticality(&self) -> Option<&'static str> {
        crate::sla::device_value(self.device_value.as_deref()?)
    }
    /// §7: excluded machines are never imported as assets, even when healthy.
    pub fn excluded(&self) -> bool {
        self.is_excluded == Some(true)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct VulnRow {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub os_platform: Option<String>,
    #[serde(default)]
    pub software_vendor: Option<String>,
    #[serde(default)]
    pub software_name: Option<String>,
    #[serde(default)]
    pub software_version: Option<String>,
    #[serde(default)]
    pub cve_id: Option<String>,
    #[serde(default)]
    pub vulnerability_severity_level: Option<String>,
    #[serde(default)]
    pub recommended_security_update: Option<String>,
    #[serde(default)]
    pub recommended_security_update_url: Option<String>,
    #[serde(default)]
    pub disk_paths: Option<Vec<String>>,
    #[serde(default)]
    pub registry_paths: Option<Vec<String>>,
    #[serde(default)]
    pub last_seen_timestamp: Option<String>,
    #[serde(default)]
    pub first_seen_timestamp: Option<String>,
    #[serde(default)]
    pub exploitability_level: Option<String>,
    #[serde(default)]
    pub is_exploit_available: Option<bool>,
    #[serde(default, deserialize_with = "opt_f64")]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub end_of_support_status: Option<String>,
    #[serde(default)]
    pub end_of_support_date: Option<String>,
    #[serde(default)]
    pub cve_mitigation_status: Option<String>,
    #[serde(default)]
    pub rbac_group_id: Option<Value>,
    #[serde(default)]
    pub rbac_group_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub event_timestamp: Option<String>,
}

impl From<VulnRow> for Vulnerability {
    fn from(row: VulnRow) -> Self {
        Self {
            id: row.id,
            device_id: row.device_id,
            device_name: row.device_name,
            os_platform: row.os_platform,
            software_vendor: row.software_vendor,
            software_name: row.software_name,
            software_version: row.software_version,
            cve_id: row.cve_id,
            vulnerability_severity_level: row.vulnerability_severity_level,
            recommended_security_update: row.recommended_security_update,
            recommended_security_update_url: row.recommended_security_update_url,
            disk_paths: row.disk_paths,
            registry_paths: row.registry_paths,
            last_seen_timestamp: row.last_seen_timestamp,
            first_seen_timestamp: row.first_seen_timestamp,
            exploitability_level: row.exploitability_level,
            is_exploit_available: row.is_exploit_available,
            cvss_score: row.cvss_score,
            end_of_support_status: row.end_of_support_status,
            end_of_support_date: row.end_of_support_date,
            cve_mitigation_status: row.cve_mitigation_status,
            rbac_group_id: row
                .rbac_group_id
                .filter(|value| !value.is_null())
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| value.to_string())
                }),
            rbac_group_name: row.rbac_group_name,
            status: row.status,
            event_timestamp: row.event_timestamp,
        }
    }
}

pub(crate) trait Normalize: serde::de::DeserializeOwned {
    type Output;
    fn normalize(self) -> Self::Output;
}

impl Normalize for Machine {
    type Output = Self;
    fn normalize(self) -> Self {
        self
    }
}

impl Normalize for VulnRow {
    type Output = Vulnerability;
    fn normalize(self) -> Self::Output {
        self.into()
    }
}

pub struct Pages<T: Normalize> {
    client: DefenderClient,
    next_url: Option<String>,
    seen: HashSet<String>,
    page: u32,
    row_word: &'static str,
    marker: PhantomData<fn() -> T>,
}

impl<T: Normalize> Pages<T> {
    pub async fn next_page(&mut self) -> Result<Option<Vec<T::Output>>> {
        let Some(url) = self.next_url.as_deref() else {
            return Ok(None);
        };
        self.page += 1;
        if self.page > self.client.max_pages {
            return Err(SyncError::Abort(
                "Defender pagination page cap reached; export incomplete".into(),
            ));
        }
        let value = self.client.get_json(url).await?;
        let (items, next) = http::paged_results(&value, "value", "@odata.nextLink", "defender")?;
        let rows = parse_rows::<T>(items, self.page as usize, self.row_word)?;
        debug!(
            system = "defender",
            page = self.page,
            rows_this_page = rows.len(),
            "fetched page"
        );
        self.next_url = next
            .map(|next| http::validate_next_link(next, &self.client.api, &mut self.seen))
            .transpose()?
            .map(|url| url.as_str().to_string());
        Ok(Some(rows))
    }
}

struct CachedToken {
    value: SecretString,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct DefenderClient {
    http: Client,
    api: Url,
    token_url: String,
    client_id: String,
    secret: SecretString,
    scope: String,
    cache: Arc<Mutex<Option<CachedToken>>>,
    max_attempts: u32,
    max_pages: u32,
    machine_page_size: u32,
    vuln_page_size: u32,
}

impl DefenderClient {
    pub fn new(http: Client, cfg: &Config) -> Self {
        DefenderClient {
            http,
            api: cfg.defender_api_url.clone(),
            token_url: format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                cfg.defender_tenant_id
            ),
            client_id: cfg.defender_client_id.clone(),
            secret: cfg.defender_client_secret.clone(),
            scope: cfg.defender_scope.clone(),
            cache: Arc::new(Mutex::new(None)),
            max_attempts: cfg.http_max_attempts,
            max_pages: cfg.max_pages,
            machine_page_size: cfg.machine_page_size,
            vuln_page_size: cfg.vuln_page_size,
        }
    }

    #[cfg(test)]
    pub fn test_with_token(http: Client, cfg: &Config) -> Self {
        let mut client = Self::new(http, cfg);
        client.cache = Arc::new(Mutex::new(Some(CachedToken {
            value: SecretString::new("test-token".into()),
            expires_at: Instant::now() + Duration::from_secs(60),
        })));
        client
    }

    fn api_str(&self) -> String {
        self.api.as_str().trim_end_matches('/').to_string()
    }

    /// §2.1: cached until expires_in - 60s; mutex prevents refresh stampede.
    async fn token(&self) -> Result<String> {
        let mut guard = self.cache.lock().await;
        if let Some(c) = guard.as_ref() {
            if Instant::now() < c.expires_at {
                return Ok(c.value.expose_secret().to_string());
            }
        }
        let resp = http::send_with_retry("defender-auth", self.max_attempts, || {
            self.http.post(&self.token_url).form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.secret.expose_secret()),
                ("scope", self.scope.as_str()),
            ])
        })
        .await?;
        if !resp.status().is_success() {
            // Do not include the body: it can echo request details.
            return Err(SyncError::Auth(format!(
                "Defender token request failed: HTTP {} (check tenant/client/scope and admin consent)",
                resp.status().as_u16()
            )));
        }
        let v: Value = resp.json().await.map_err(SyncError::from)?;
        let token = v
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| SyncError::Auth("token response missing access_token".into()))?;
        let expires_in = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
        let ttl = expires_in.saturating_sub(60).max(30);
        *guard = Some(CachedToken {
            value: SecretString::new(token.to_string()),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(token.to_string())
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        let mut retried = false;
        loop {
            let token = self.token().await?;
            let resp = http::send_with_retry("defender", self.max_attempts, || {
                self.http.get(url).bearer_auth(&token)
            })
            .await?;
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED {
                if retried {
                    return Err(SyncError::Auth(
                        "repeated 401 from Defender after token refresh — check application permissions and admin consent".into(),
                    ));
                }
                retried = true;
                *self.cache.lock().await = None;
                continue;
            }
            if !status.is_success() {
                return Err(SyncError::Defender(format!(
                    "GET failed: HTTP {}",
                    status.as_u16()
                )));
            }
            return http::json_body(resp, "defender").await;
        }
    }

    fn pages<T: Normalize>(&self, first_url: String, row_word: &'static str) -> Pages<T> {
        let mut seen = HashSet::new();
        seen.insert(first_url.clone());
        Pages {
            client: self.clone(),
            next_url: Some(first_url),
            seen,
            page: 0,
            row_word,
            marker: PhantomData,
        }
    }

    pub async fn check_access(&self) -> Result<()> {
        self.get_json(&format!("{}/api/machines?$top=1", self.api_str()))
            .await
            .map(|_| ())
    }

    pub async fn fetch_machines(&self) -> Result<Vec<Machine>> {
        let mut pages = self.pages::<Machine>(
            format!(
                "{}/api/machines?$top={}&$filter=isExcluded%20eq%20false",
                self.api_str(),
                self.machine_page_size
            ),
            "machine",
        );
        let mut machines = Vec::new();
        while let Some(page) = pages.next_page().await? {
            machines.extend(page);
        }
        Ok(machines)
    }

    pub fn baseline_pages(&self) -> Pages<VulnRow> {
        self.pages(
            format!(
                "{}/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={}",
                self.api_str(),
                self.vuln_page_size
            ),
            "vulnerability",
        )
    }

    pub fn delta_pages(&self, since: DateTime<Utc>) -> Pages<VulnRow> {
        self.pages(
            format!(
                "{}/api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime={}&pageSize={}",
                self.api_str(),
                domain::rfc3339_utc(since),
                self.vuln_page_size
            ),
            "vulnerability",
        )
    }
}

/// Parse and normalize a page, reporting its page and row index on failure.
/// Parsing per page drops the intermediate
/// `Value`s page by page instead of holding every page's raw JSON at once.
/// The serde detail is deliberately omitted: it can echo row values (e.g. a
/// wrong-typed `diskPaths`) into logs, violating §10.3.
fn parse_rows<T: Normalize>(rows: &[Value], page: usize, row_word: &str) -> Result<Vec<T::Output>> {
    rows.iter()
        .enumerate()
        .map(|(i, v)| {
            serde_json::from_value::<T>(v.clone())
                .map(T::normalize)
                .map_err(|_| {
                    SyncError::Defender(format!(
                        "{row_word} page {page} row {}: schema mismatch (details omitted for log hygiene)",
                        i + 1
                    ))
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_parses_exclusion_and_metadata_fields() {
        let m: Machine = serde_json::from_value(serde_json::json!({
            "id": "m-1",
            "computerDnsName": "host.example",
            "osPlatform": "Windows11",
            "osVersion": "10.0.19045",
            "osBuild": "19045.5555",
            "healthStatus": "Active",
            "onboardingStatus": "Onboarded",
            "managedBy": "microsoftDefenderATP",
            "isExcluded": true,
            "version": "10.0.19045.5555",
            "machineTags": [" production ", "critical", "production", "Corporate servers", ""],
            "deviceValue": "Normal"
        }))
        .unwrap();
        assert!(m.excluded());
        assert_eq!(m.managed_by.as_deref(), Some("microsoftDefenderATP"));
        assert_eq!(m.os_build.as_deref(), Some("19045.5555"));
        assert_eq!(m.version.as_deref(), Some("10.0.19045.5555"));
        assert_eq!(m.tags(), ["production", "critical", "Corporate_servers"]);
        assert_eq!(m.criticality(), Some("medium"));
        // Absent fields default to None/false.
        let m2: Machine = serde_json::from_value(serde_json::json!({"id": "m-2"})).unwrap();
        assert!(!m2.excluded());
        assert!(m2.managed_by.is_none());
    }

    #[test]
    fn machine_health_eligibility() {
        for (health, expected) in [
            (None, true),
            (Some("Active"), true),
            (Some(" active "), true),
            (Some("Inactive"), false),
            (Some("ImpairedCommunication"), false),
        ] {
            let m: Machine = serde_json::from_value(serde_json::json!({
                "id": "m-1",
                "healthStatus": health,
            }))
            .unwrap();
            assert_eq!(m.eligible(), expected, "{health:?}");
        }
    }

    #[test]
    fn device_value_maps_to_defectdojo_criticality() {
        for (value, expected) in [
            ("Very Low", Some("very low")),
            ("Low", Some("low")),
            ("Normal", Some("medium")),
            ("Medium", Some("medium")),
            ("High", Some("high")),
            ("Very High", Some("very high")),
            ("Unknown", None),
        ] {
            let m: Machine = serde_json::from_value(serde_json::json!({
                "id": "m-1",
                "deviceValue": value
            }))
            .unwrap();
            assert_eq!(m.criticality(), expected, "{value}");
        }
    }

    #[test]
    fn machine_parses_integer_os_build() {
        // Some tenants return osBuild as an integer (e.g. 26200), not a string.
        let m: Machine = serde_json::from_value(serde_json::json!({
            "id": "m-1",
            "osBuild": 26200
        }))
        .unwrap();
        assert_eq!(m.os_build.as_deref(), Some("26200"));
    }

    #[test]
    fn cvss_accepts_number_string_and_absent() {
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m-1",
            "cvssScore": 7.5
        }))
        .unwrap();
        assert_eq!(row.cvss_score, Some(7.5));
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m-1",
            "cvssScore": "8.1"
        }))
        .unwrap();
        assert_eq!(row.cvss_score, Some(8.1));
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m-1",
            "cvssScore": 8
        }))
        .unwrap();
        assert_eq!(row.cvss_score, Some(8.0));
        let row: VulnRow = serde_json::from_value(serde_json::json!({
            "deviceId": "m-1"
        }))
        .unwrap();
        assert_eq!(row.cvss_score, None);
    }

    #[test]
    fn parse_rows_reports_global_row_index() {
        let rows: Vec<Value> = serde_json::from_str(r#"[{"id":"a"},{"id":123}]"#).unwrap();
        let err = parse_rows::<Machine>(&rows, 5, "machine").unwrap_err();
        assert!(
            err.to_string().contains("machine page 5 row 2"),
            "got: {err}"
        );
    }
}
