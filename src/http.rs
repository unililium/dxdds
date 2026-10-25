//! Shared HTTP retry layer, pagination-link validation, JSON protocol checks.
//! The retry layer inspects raw status/headers before error conversion (§8.2).

use chrono::{DateTime, Utc};
use reqwest::header::CONTENT_TYPE;
use reqwest::{RequestBuilder, Response};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

use crate::error::{Result, SyncError};

pub fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Exponential backoff ~1s doubling, capped at 60s, full jitter.
pub fn backoff_delay(failed_attempt: u32) -> Duration {
    let shift = failed_attempt.saturating_sub(1).min(6);
    let cap_ms = 60_000u64;
    let ceiling = 1000u64.saturating_mul(1u64 << shift).min(cap_ms);
    let jitter = (uuid::Uuid::new_v4().as_u128() % (ceiling as u128 + 1)) as u64;
    Duration::from_millis(jitter)
}

const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

fn retry_after_value(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    let delay = match value.parse::<u64>() {
        Ok(seconds) => Duration::from_secs(seconds),
        Err(_) => {
            let at = DateTime::parse_from_rfc2822(value)
                .ok()?
                .with_timezone(&Utc);
            at.signed_duration_since(now).to_std().unwrap_or_default()
        }
    };
    Some(delay.min(MAX_RETRY_DELAY))
}

pub fn retry_after(resp: &Response) -> Option<Duration> {
    retry_after_value(
        resp.headers()
            .get(reqwest::header::RETRY_AFTER)?
            .to_str()
            .ok()?,
        Utc::now(),
    )
}

pub fn paged_results<'a>(
    page: &'a Value,
    items_field: &str,
    next_field: &str,
    label: &str,
) -> Result<(&'a [Value], Option<&'a str>)> {
    let items = page
        .get(items_field)
        .and_then(Value::as_array)
        .ok_or_else(|| SyncError::Protocol(format!("{label}: page missing {items_field} array")))?;
    let next = match page.get(next_field) {
        None | Some(Value::Null) => None,
        Some(Value::String(next)) => Some(next.as_str()),
        Some(_) => {
            return Err(SyncError::Protocol(format!(
                "{label}: pagination link {next_field} must be a string or null"
            )))
        }
    };
    Ok((items, next))
}

/// Retry policy for idempotent requests (GET/PATCH, token POST).
/// Returns the final response; the caller inspects non-2xx statuses.
pub async fn send_with_retry<F>(
    system: &'static str,
    max_attempts: u32,
    build: F,
) -> Result<Response>
where
    F: Fn() -> RequestBuilder,
{
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match build().send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if retryable_status(status) && attempt < max_attempts {
                    let delay = retry_after(&resp)
                        .map(|d| d.max(backoff_delay(attempt)))
                        .unwrap_or_else(|| backoff_delay(attempt));
                    tracing::warn!(
                        system,
                        status,
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        "transient HTTP status, retrying"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Ok(resp);
            }
            Err(e) => {
                let transient = e.is_timeout() || e.is_connect() || e.is_request();
                if transient && attempt < max_attempts {
                    let delay = backoff_delay(attempt);
                    tracing::warn!(
                        system,
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        "transient transport error, retrying"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(SyncError::Http(e));
            }
        }
    }
}

/// §2.3 / §3.4: absolute URL, no user info, origin must match the configured
/// API origin, no repeats. Path and query are preserved exactly.
pub fn validate_next_link(next: &str, allowed: &Url, seen: &mut HashSet<String>) -> Result<Url> {
    let u =
        Url::parse(next).map_err(|_| SyncError::Protocol("malformed pagination link".into()))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(SyncError::Protocol(
            "pagination link contains user info".into(),
        ));
    }
    if u.origin() != allowed.origin() {
        return Err(SyncError::Protocol(
            "cross-origin pagination link rejected (credentials not forwarded)".into(),
        ));
    }
    if !seen.insert(u.as_str().to_string()) {
        return Err(SyncError::Protocol(
            "repeated pagination link detected, aborting".into(),
        ));
    }
    Ok(u)
}

/// §3.3: an HTML/non-JSON response where JSON was expected is a protocol error.
pub async fn json_body(resp: Response, label: &str) -> Result<Value> {
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !ct.to_ascii_lowercase().contains("json") {
        return Err(SyncError::Protocol(format!(
            "{label}: expected JSON response but got content-type '{ct}' (HTML/proxy error? check base URL and trailing slashes)"
        )));
    }
    let text = resp.text().await.map_err(SyncError::Http)?;
    serde_json::from_str(&text)
        .map_err(|e| SyncError::Protocol(format!("{label}: invalid JSON response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_statuses() {
        for s in [408, 429, 500, 502, 503, 504] {
            assert!(retryable_status(s));
        }
        for s in [200, 201, 400, 401, 403, 404, 409, 422] {
            assert!(!retryable_status(s));
        }
    }

    #[test]
    fn backoff_bounded_and_jittered() {
        for a in 1..12 {
            let d = backoff_delay(a);
            assert!(d <= Duration::from_secs(60));
        }
        assert!(backoff_delay(1) <= Duration::from_secs(1));
    }

    #[test]
    fn retry_after_is_capped_and_accepts_http_dates() {
        use chrono::{TimeZone, Utc};

        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            retry_after_value("18446744073709551615", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            retry_after_value("Thu, 01 Jan 2026 00:00:30 GMT", now),
            Some(Duration::from_secs(30))
        );
        assert_eq!(retry_after_value("not-a-delay", now), None);
    }

    #[test]
    fn pagination_envelopes_require_arrays_and_valid_next_links() {
        let page = serde_json::json!({"value": [], "@odata.nextLink": null});
        assert!(paged_results(&page, "value", "@odata.nextLink", "defender").is_ok());
        for malformed in [
            serde_json::json!({}),
            serde_json::json!({"value": {}, "@odata.nextLink": null}),
            serde_json::json!({"value": [], "@odata.nextLink": 42}),
        ] {
            assert!(
                paged_results(&malformed, "value", "@odata.nextLink", "defender").is_err(),
                "accepted malformed page: {malformed}"
            );
        }
    }

    #[test]
    fn next_link_validation() {
        let base = Url::parse("https://api-eu.security.microsoft.com").unwrap();
        let mut seen = HashSet::new();
        let ok = validate_next_link(
            "https://api-eu.security.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=abc%20x",
            &base,
            &mut seen,
        )
        .unwrap();
        // path + query preserved exactly
        assert_eq!(
            ok.as_str(),
            "https://api-eu.security.microsoft.com/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=abc%20x"
        );
        // repeated link aborts (oracle 41)
        assert!(validate_next_link(ok.as_str(), &base, &mut seen).is_err());
        // cross-origin rejected (oracle 43/52)
        assert!(validate_next_link("https://evil.example/api/machines", &base, &mut seen).is_err());
        // scheme downgrade rejected via origin mismatch
        assert!(validate_next_link(
            "http://api-eu.security.microsoft.com/api/machines",
            &base,
            &mut seen
        )
        .is_err());
        // user info rejected
        assert!(validate_next_link(
            "https://user:pw@api-eu.security.microsoft.com/api",
            &base,
            &mut seen
        )
        .is_err());
        // malformed rejected
        assert!(validate_next_link("not a url", &base, &mut seen).is_err());
    }
}
