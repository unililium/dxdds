//! §9 configuration: env-driven, all validation errors collected and reported
//! together, secret direct/file precedence enforced.

use secrecy::SecretString;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

#[derive(Clone)]
pub struct Config {
    pub defender_tenant_id: String,
    pub defender_client_id: String,
    pub defender_client_secret: SecretString,
    pub defender_api_url: Url,
    pub defender_scope: String,
    pub machine_page_size: u32,
    pub vuln_page_size: u32,
    pub dd_url: Url,
    pub dd_api_token: SecretString,
    pub dd_allow_insecure_http: bool,
    pub dd_ca_bundle_path: Option<PathBuf>,
    pub dd_page_size: u32,
    pub product_type_name: String,
    pub product_description: String,
    pub engagement_name: String,
    pub test_name: String,
    pub test_type_name: String,
    pub environment_name: String,
    pub interval_seconds: u64,
    pub max_lookback_hours: u64,
    pub cursor_overlap_seconds: i64,
    pub run_baseline: bool,
    pub allowed_onboarding_statuses: HashSet<String>,
    pub max_pages: u32,
    pub state_db_path: PathBuf,
    pub sla_config_path: PathBuf,
    pub log_level: String,
    pub http_connect_timeout: Duration,
    pub http_request_timeout: Duration,
    pub http_max_attempts: u32,
}

fn get<'a>(vars: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    vars.get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s as &str)
}

fn req(vars: &HashMap<String, String>, key: &str, errors: &mut Vec<String>) -> Option<String> {
    match get(vars, key) {
        Some(v) => Some(v.to_string()),
        None => {
            errors.push(format!("{key}: required but not set"));
            None
        }
    }
}

fn str_or(vars: &HashMap<String, String>, key: &str, default: &str) -> String {
    get(vars, key).unwrap_or(default).to_string()
}

fn boolean(
    vars: &HashMap<String, String>,
    key: &str,
    default: bool,
    errors: &mut Vec<String>,
) -> bool {
    match get(vars, key).map(str::to_ascii_lowercase).as_deref() {
        Some("true" | "1" | "yes") => true,
        Some("false" | "0" | "no") => false,
        Some(_) => {
            errors.push(format!("{key}: must be true/false, yes/no, or 1/0"));
            default
        }
        None => default,
    }
}

fn num(
    vars: &HashMap<String, String>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
    errors: &mut Vec<String>,
) -> u64 {
    match get(vars, key) {
        None => default,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if (min..=max).contains(&n) => n,
            _ => {
                errors.push(format!("{key}: must be an integer in {min}..={max}"));
                default
            }
        },
    }
}

/// §9.2: exactly one of direct value / file path; file has one trailing
/// CR/LF removed; empty files invalid.
fn secret(
    vars: &HashMap<String, String>,
    direct: &str,
    file: &str,
    errors: &mut Vec<String>,
) -> Option<SecretString> {
    match (get(vars, direct), get(vars, file)) {
        (Some(_), Some(_)) => {
            errors.push(format!(
                "{direct}/{file}: ambiguous, set exactly one of them"
            ));
            None
        }
        (Some(v), None) => Some(SecretString::new(v.to_string())),
        (None, Some(p)) => match std::fs::read_to_string(p) {
            Ok(content) => {
                let stripped = content
                    .strip_suffix("\r\n")
                    .or_else(|| content.strip_suffix('\n'))
                    .unwrap_or(&content);
                if stripped.is_empty() {
                    errors.push(format!("{file}: secret file is empty"));
                    None
                } else {
                    Some(SecretString::new(stripped.to_string()))
                }
            }
            Err(e) => {
                errors.push(format!("{file}: unreadable: {e}"));
                None
            }
        },
        (None, None) => {
            errors.push(format!("{direct}: required (or set {file})"));
            None
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately redacted: secrets are never printed (§10.3).
        f.debug_struct("Config")
            .field("defender_tenant_id", &self.defender_tenant_id)
            .field("defender_client_id", &self.defender_client_id)
            .field("defender_client_secret", &"[REDACTED]")
            .field("defender_api_url", &self.defender_api_url.as_str())
            .field("defender_scope", &self.defender_scope)
            .field("machine_page_size", &self.machine_page_size)
            .field("vuln_page_size", &self.vuln_page_size)
            .field("dd_url", &self.dd_url.as_str())
            .field("dd_api_token", &"[REDACTED]")
            .field("dd_allow_insecure_http", &self.dd_allow_insecure_http)
            .field("dd_page_size", &self.dd_page_size)
            .field("interval_seconds", &self.interval_seconds)
            .field("max_lookback_hours", &self.max_lookback_hours)
            .field("cursor_overlap_seconds", &self.cursor_overlap_seconds)
            .field("run_baseline", &self.run_baseline)
            .field(
                "allowed_onboarding_statuses",
                &self.allowed_onboarding_statuses,
            )
            .field("max_pages", &self.max_pages)
            .field("log_level", &self.log_level)
            .finish()
    }
}

fn is_loopback(u: &Url) -> bool {
    match u.host_str() {
        Some("localhost") => true,
        Some(h) => h
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false),
        None => false,
    }
}

impl Config {
    pub fn allows_onboarding_status(&self, status: Option<&str>) -> bool {
        self.allowed_onboarding_statuses.is_empty()
            || status.is_some_and(|s| {
                self.allowed_onboarding_statuses
                    .contains(&s.trim().to_ascii_lowercase())
            })
    }

    pub fn from_env() -> crate::error::Result<Config> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars).map_err(|errs| crate::error::SyncError::Config(errs.join("\n")))
    }

    pub fn from_map(vars: &HashMap<String, String>) -> std::result::Result<Config, Vec<String>> {
        let mut errors: Vec<String> = Vec::new();

        let tenant = req(vars, "DEFENDER_TENANT_ID", &mut errors);
        let client_id = req(vars, "DEFENDER_CLIENT_ID", &mut errors);
        let client_secret = secret(
            vars,
            "DEFENDER_CLIENT_SECRET",
            "DEFENDER_CLIENT_SECRET_FILE",
            &mut errors,
        );
        let dd_token = secret(vars, "DD_API_TOKEN", "DD_API_TOKEN_FILE", &mut errors);
        let dd_url_raw = req(vars, "DD_URL", &mut errors);

        let api_url = match Url::parse(&str_or(
            vars,
            "DEFENDER_API_URL",
            "https://api-eu.security.microsoft.com",
        )) {
            Ok(u) if u.scheme() == "https" && u.host().is_some() => Some(u),
            Ok(_) => {
                errors.push("DEFENDER_API_URL: must be an absolute https origin".into());
                None
            }
            Err(_) => {
                errors.push("DEFENDER_API_URL: invalid absolute URL".into());
                None
            }
        };

        let allow_insecure = boolean(vars, "DD_ALLOW_INSECURE_HTTP", false, &mut errors);
        let run_baseline = boolean(vars, "SYNC_RUN_BASELINE", true, &mut errors);
        let dd_url = dd_url_raw.and_then(|raw| match Url::parse(&raw) {
            Ok(u) if u.host().is_some() => match u.scheme() {
                "https" => Some(u),
                "http" if is_loopback(&u) || allow_insecure => Some(u),
                "http" => {
                    errors.push("DD_URL: plain HTTP to a non-loopback host requires DD_ALLOW_INSECURE_HTTP=true".into());
                    None
                }
                s => {
                    errors.push(format!("DD_URL: unsupported scheme '{s}'"));
                    None
                }
            },
            _ => {
                errors.push("DD_URL: invalid absolute URL".into());
                None
            }
        });

        let ca_bundle = get(vars, "DD_CA_BUNDLE_PATH").map(PathBuf::from);
        if let Some(p) = &ca_bundle {
            if !p.is_file() {
                errors.push(format!(
                    "DD_CA_BUNDLE_PATH: {} is not a readable file",
                    p.display()
                ));
            }
        }

        let machine_page_size = num(
            vars,
            "DEFENDER_MACHINE_PAGE_SIZE",
            10000,
            1,
            10000,
            &mut errors,
        ) as u32;
        let vuln_page_size = num(
            vars,
            "DEFENDER_VULNERABILITY_PAGE_SIZE",
            25000,
            1,
            200000,
            &mut errors,
        ) as u32;
        let dd_page_size = num(vars, "DD_PAGE_SIZE", 1000, 1, 10000, &mut errors) as u32;
        let interval = num(
            vars,
            "SYNC_INTERVAL_SECONDS",
            3600,
            0,
            31_536_000,
            &mut errors,
        );
        let lookback = num(
            vars,
            "SYNC_DELTA_MAX_LOOKBACK_HOURS",
            336,
            1,
            336,
            &mut errors,
        );
        let overlap = num(
            vars,
            "SYNC_CURSOR_OVERLAP_SECONDS",
            1,
            0,
            86400,
            &mut errors,
        ) as i64;
        let max_pages = num(vars, "SYNC_MAX_PAGES", 10000, 1, 1_000_000, &mut errors) as u32;
        let connect_to = num(
            vars,
            "HTTP_CONNECT_TIMEOUT_SECONDS",
            10,
            1,
            600,
            &mut errors,
        );
        let request_to = num(
            vars,
            "HTTP_REQUEST_TIMEOUT_SECONDS",
            120,
            1,
            3600,
            &mut errors,
        );
        let attempts = num(vars, "HTTP_MAX_ATTEMPTS", 5, 1, 20, &mut errors) as u32;
        if connect_to >= request_to {
            errors.push(
                "HTTP_CONNECT_TIMEOUT_SECONDS must be less than HTTP_REQUEST_TIMEOUT_SECONDS"
                    .into(),
            );
        }

        let db_path = PathBuf::from(str_or(vars, "STATE_DB_PATH", "./defender_dojo_sync.sqlite"));
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    errors.push(format!(
                        "STATE_DB_PATH: parent directory {} not writable: {e}",
                        parent.display()
                    ));
                }
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Config {
            defender_tenant_id: tenant.unwrap(),
            defender_client_id: client_id.unwrap(),
            defender_client_secret: client_secret.unwrap(),
            defender_api_url: api_url.unwrap(),
            defender_scope: str_or(
                vars,
                "DEFENDER_SCOPE",
                "https://api.securitycenter.windows.com/.default",
            ),
            machine_page_size,
            vuln_page_size,
            dd_url: dd_url.unwrap(),
            dd_api_token: dd_token.unwrap(),
            dd_allow_insecure_http: allow_insecure,
            dd_ca_bundle_path: ca_bundle,
            dd_page_size,
            product_type_name: str_or(vars, "DD_PRODUCT_TYPE_NAME", "Defender XDR"),
            product_description: str_or(
                vars,
                "DD_PRODUCT_DESCRIPTION",
                "Managed by Defender XDR sync",
            ),
            engagement_name: str_or(vars, "DD_ENGAGEMENT_NAME", "Defender XDR Sync"),
            test_name: str_or(vars, "DD_TEST_NAME", "Microsoft Defender XDR Scan"),
            test_type_name: str_or(vars, "DD_TEST_TYPE_NAME", "Microsoft Defender XDR Scan"),
            environment_name: str_or(vars, "DD_ENVIRONMENT_NAME", "Development"),
            interval_seconds: interval,
            max_lookback_hours: lookback,
            cursor_overlap_seconds: overlap,
            run_baseline,
            allowed_onboarding_statuses: get(vars, "SYNC_ALLOWED_ONBOARDING_STATUSES")
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .collect(),
            max_pages,
            state_db_path: db_path,
            sla_config_path: PathBuf::from(str_or(vars, "SLA_CONFIG_PATH", "SLA.config.yml")),
            log_level: str_or(vars, "LOG_LEVEL", "INFO"),
            http_connect_timeout: Duration::from_secs(connect_to),
            http_request_timeout: Duration::from_secs(request_to),
            http_max_attempts: attempts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_vars() -> HashMap<String, String> {
        [
            ("DEFENDER_TENANT_ID", "tenant"),
            ("DEFENDER_CLIENT_ID", "client"),
            ("DEFENDER_CLIENT_SECRET", "secret"),
            ("DD_URL", "https://dojo.example"),
            ("DD_API_TOKEN", "token"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn missing_required_reported_together() {
        // oracle 60
        let errs = Config::from_map(&HashMap::new()).unwrap_err();
        let joined = errs.join("\n");
        for key in [
            "DEFENDER_TENANT_ID",
            "DEFENDER_CLIENT_ID",
            "DEFENDER_CLIENT_SECRET",
            "DD_URL",
            "DD_API_TOKEN",
        ] {
            assert!(joined.contains(key), "missing {key} in: {joined}");
        }
    }

    #[test]
    fn valid_minimal_config() {
        let cfg = Config::from_map(&base_vars()).unwrap();
        assert_eq!(cfg.machine_page_size, 10000);
        assert_eq!(cfg.vuln_page_size, 25000);
        assert_eq!(cfg.dd_page_size, 1000);
        assert_eq!(cfg.max_lookback_hours, 336);
        assert!(cfg.run_baseline);
        assert_eq!(cfg.cursor_overlap_seconds, 1);
    }

    #[test]
    fn onboarding_allowlist_is_optional_and_normalized() {
        let mut vars = base_vars();
        for value in [None, Some(""), Some("  "), Some(", ,")] {
            if let Some(value) = value {
                vars.insert("SYNC_ALLOWED_ONBOARDING_STATUSES".into(), value.into());
            }
            let cfg = Config::from_map(&vars).unwrap();
            for status in [None, Some(""), Some("Unknown"), Some("Offboarded")] {
                assert!(cfg.allows_onboarding_status(status));
            }
        }
        vars.insert(
            "SYNC_ALLOWED_ONBOARDING_STATUSES".into(),
            " Onboarded,CanBeOnboarded,onboarded, ".into(),
        );
        let cfg = Config::from_map(&vars).unwrap();
        assert_eq!(cfg.allowed_onboarding_statuses.len(), 2);
        for status in ["Onboarded", " onboarded ", "CANBEONBOARDED"] {
            assert!(cfg.allows_onboarding_status(Some(status)));
        }
        for status in [None, Some(""), Some("Offboarded"), Some("Unknown")] {
            assert!(!cfg.allows_onboarding_status(status));
        }
    }

    #[test]
    fn conflicting_secret_sources_fail() {
        // oracle 61
        let mut v = base_vars();
        v.insert("DD_API_TOKEN_FILE".into(), "/tmp/x".into());
        let errs = Config::from_map(&v).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.contains("DD_API_TOKEN") && e.contains("ambiguous")));
    }

    #[test]
    fn range_validation() {
        // oracle 62
        for (k, bad) in [
            ("DEFENDER_MACHINE_PAGE_SIZE", "0"),
            ("DEFENDER_MACHINE_PAGE_SIZE", "10001"),
            ("DEFENDER_VULNERABILITY_PAGE_SIZE", "200001"),
            ("DD_PAGE_SIZE", "0"),
            ("DD_PAGE_SIZE", "10001"),
            ("SYNC_DELTA_MAX_LOOKBACK_HOURS", "337"),
            ("SYNC_DELTA_MAX_LOOKBACK_HOURS", "0"),
            ("SYNC_MAX_PAGES", "0"),
        ] {
            let mut v = base_vars();
            v.insert(k.into(), bad.into());
            assert!(Config::from_map(&v).is_err(), "{k}={bad} accepted");
        }
    }

    #[test]
    fn invalid_booleans_are_rejected() {
        for key in ["DD_ALLOW_INSECURE_HTTP", "SYNC_RUN_BASELINE"] {
            let mut vars = base_vars();
            vars.insert(key.into(), "treu".into());
            let errors = Config::from_map(&vars).unwrap_err();
            assert!(errors.iter().any(|error| error.starts_with(key)));
        }
    }

    #[test]
    fn insecure_http_rules() {
        // oracle 63
        let mut v = base_vars();
        v.insert("DD_URL".into(), "http://dojo.example".into());
        assert!(Config::from_map(&v).is_err());
        v.insert("DD_ALLOW_INSECURE_HTTP".into(), "true".into());
        assert!(Config::from_map(&v).is_ok());
        v.remove("DD_ALLOW_INSECURE_HTTP");
        v.insert("DD_URL".into(), "http://localhost:8080".into());
        assert!(Config::from_map(&v).is_ok());
        v.insert("DD_URL".into(), "http://127.0.0.1:8080".into());
        assert!(Config::from_map(&v).is_ok());
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        // oracle 64 (partial): secrecy wrappers never print the value
        let s = SecretString::new("super-secret-value".to_string());
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super-secret-value"));
    }

    #[test]
    fn timeout_relationship() {
        let mut v = base_vars();
        v.insert("HTTP_CONNECT_TIMEOUT_SECONDS".into(), "120".into());
        v.insert("HTTP_REQUEST_TIMEOUT_SECONDS".into(), "120".into());
        assert!(Config::from_map(&v).is_err());
    }
}
