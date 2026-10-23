//! Validated YAML configuration and create-only SLA resolution.

use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::defectdojo::{references_id, DojoClient};
use crate::error::{Result, SyncError};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlaConfig {
    sla_configurations: Vec<SlaConfiguration>,
    device_value_mappings: BTreeMap<String, String>,
    #[serde(default)]
    tag_mappings: Vec<TagMapping>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TagMapping {
    tag: String,
    sla: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlaMappings {
    pub device_values: BTreeMap<String, i64>,
    pub tags: Vec<(String, i64)>,
}

impl SlaMappings {
    pub fn selected_id(&self, tags: &[String], value: Option<&str>) -> Option<i64> {
        self.tags
            .iter()
            .find(|(tag, _)| tags.contains(tag))
            .map(|(_, id)| *id)
            .or_else(|| mapped_id(&self.device_values, value))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlaConfiguration {
    custom_sla_name: String,
    description: String,
    findings: Findings,
    restart_sla_when_findings_are_reactivated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Findings {
    critical: FindingSla,
    high: FindingSla,
    medium: FindingSla,
    low: FindingSla,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingSla {
    sla_days: u32,
    enforce: bool,
}

/// Defender's Normal value corresponds to DefectDojo's Medium criticality.
pub fn device_value(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "very low" => Some("very low"),
        "low" => Some("low"),
        "normal" | "medium" => Some("medium"),
        "high" => Some("high"),
        "very high" => Some("very high"),
        _ => None,
    }
}

impl SlaConfiguration {
    fn body(&self) -> Value {
        let mut body = json!({
            "name": self.custom_sla_name,
            "description": self.description,
            "restart_sla_on_reactivation": self.restart_sla_when_findings_are_reactivated,
        });
        for (severity, finding) in self.findings.entries() {
            body[severity] = json!(finding.sla_days);
            body[format!("enforce_{severity}")] = json!(finding.enforce);
        }
        body
    }
}

impl Findings {
    fn entries(&self) -> [(&'static str, &FindingSla); 4] {
        [
            ("critical", &self.critical),
            ("high", &self.high),
            ("medium", &self.medium),
            ("low", &self.low),
        ]
    }
}

impl SlaConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| SyncError::Config(format!("{}: {e}", path.display())))?;
        Self::parse(&text).map_err(|e| SyncError::Config(format!("{}: {e}", path.display())))
    }

    fn parse(text: &str) -> std::result::Result<Self, String> {
        // Parsing to Value first rejects duplicate keys, including map entries
        // that a direct BTreeMap deserialization would silently overwrite.
        let value: yaml_serde::Value = yaml_serde::from_str(text).map_err(|e| e.to_string())?;
        let mut config: Self = yaml_serde::from_value(value).map_err(|e| e.to_string())?;
        if config.sla_configurations.is_empty() || config.device_value_mappings.is_empty() {
            return Err("sla_configurations and device_value_mappings must not be empty".into());
        }
        let mut names = HashSet::new();
        for sla in &config.sla_configurations {
            let name = &sla.custom_sla_name;
            if name.trim().is_empty() || name.trim() != name || !names.insert(name.as_str()) {
                return Err(
                    "SLA names must be unique, nonempty and have no surrounding whitespace".into(),
                );
            }
            for (severity, finding) in sla.findings.entries() {
                if finding.sla_days > i32::MAX as u32 {
                    return Err(format!(
                        "{name}: {severity}.sla_days must be in 0..={}",
                        i32::MAX
                    ));
                }
            }
        }
        let mut mappings = BTreeMap::new();
        for (value, name) in &config.device_value_mappings {
            let key =
                device_value(value).ok_or_else(|| format!("unknown device value: {value}"))?;
            if !names.contains(name.as_str()) {
                return Err(format!(
                    "device value {value} references undeclared SLA: {name}"
                ));
            }
            if mappings.insert(key.to_string(), name.clone()).is_some() {
                return Err(format!("duplicate normalized device value: {value}"));
            }
        }
        config.device_value_mappings = mappings;
        let mut tags = HashSet::new();
        for rule in &mut config.tag_mappings {
            rule.tag = rule.tag.trim().to_string();
            if rule.tag.is_empty() || !tags.insert(rule.tag.clone()) {
                return Err("tag_mappings tags must be nonempty and unique after trimming".into());
            }
            if !names.contains(rule.sla.as_str()) {
                return Err(format!(
                    "tag {} references undeclared SLA: {}",
                    rule.tag, rule.sla
                ));
            }
        }
        Ok(config)
    }

    /// Exact name identity only: never PATCH an existing SLA's settings.
    pub async fn ensure(&self, dojo: &DojoClient) -> Result<SlaMappings> {
        let mut ids = BTreeMap::new();
        for sla in &self.sla_configurations {
            let name = &sla.custom_sla_name;
            let id = dojo
                .lookup_or_create("SLA", "sla_configurations/", &[], &sla.body(), |v| {
                    v.get("name").and_then(Value::as_str) == Some(name.as_str())
                })
                .await?;
            ids.insert(name, id);
        }
        Ok(SlaMappings {
            device_values: self
                .device_value_mappings
                .iter()
                .map(|(value, name)| (value.clone(), ids[name]))
                .collect(),
            tags: self
                .tag_mappings
                .iter()
                .map(|rule| (rule.tag.clone(), ids[&rule.sla]))
                .collect(),
        })
    }
}

pub fn mapped_id(mappings: &BTreeMap<String, i64>, value: Option<&str>) -> Option<i64> {
    mappings.get(device_value(value?)?).copied()
}

/// No matching tag or device-value mapping preserves the current Product SLA.
pub fn product_patch(current: &Value, sla_id: Option<i64>) -> Map<String, Value> {
    let mut patch = Map::new();
    if let Some(id) = sla_id.filter(|&id| !references_id(current, "sla_configuration", id)) {
        patch.insert("sla_configuration".into(), json!(id));
    }
    patch
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = include_str!("../SLA.config.yml");

    #[test]
    fn validates_yaml_and_configuration_before_any_remote_writes() {
        let config = SlaConfig::parse(CONFIG).unwrap();
        assert_eq!(config.sla_configurations.len(), 2);
        assert_eq!(config.device_value_mappings["high"], "Critical Asset");
        for bad in [
            "sla_configurations: [".to_string(),
            "sla_configurations: []\ndevice_value_mappings: {}".to_string(),
            format!("{CONFIG}\nunknown: true"),
            format!("{CONFIG}\ndevice_value_mappings: {{}}"),
            CONFIG.replace("sla_days: 3", "sla_days: -1"),
            CONFIG.replace("sla_days: 3", "sla_days: 1.5"),
            CONFIG.replace("sla_days: 3", "sla_days: 2147483648"),
            CONFIG.replace("enforce: true", "enforce: maybe"),
            CONFIG.replace("custom_sla_name:", "custom_sla_nam:"),
            CONFIG.replace(
                "custom_sla_name: \"Non-Critical Asset\"",
                "custom_sla_name: \"Critical Asset\"",
            ),
            CONFIG.replace("high: \"Critical Asset\"", "high: \"Missing SLA\""),
            CONFIG.replace(
                "very low: \"Non-Critical Asset\"",
                "unknown: \"Non-Critical Asset\"",
            ),
            CONFIG.replace(
                "very low: \"Non-Critical Asset\"",
                "normal: \"Non-Critical Asset\"",
            ),
            CONFIG.replace(
                "very low: \"Non-Critical Asset\"",
                "low: \"Non-Critical Asset\"",
            ),
        ] {
            assert!(
                SlaConfig::parse(&bad).is_err(),
                "accepted invalid config: {bad}"
            );
        }
        assert_eq!(
            config.sla_configurations[0].body(),
            json!({
                "name": config.sla_configurations[0].custom_sla_name, "description": config.sla_configurations[0].description,
                "critical": 3, "high": 10, "medium": 30, "low": 60,
                "enforce_critical": true, "enforce_high": true, "enforce_medium": true, "enforce_low": true,
                "restart_sla_on_reactivation": false,
            })
        );
    }

    #[test]
    fn tag_rules_are_optional_validated_and_ordered() {
        // Strip the optional example section so each case supplies its own rules.
        let base = CONFIG.split("tag_mappings:").next().unwrap();
        assert!(SlaConfig::parse(base).unwrap().tag_mappings.is_empty());
        let config = SlaConfig::parse(&format!("{base}\ntag_mappings:\n  - tag: ' production '\n    sla: 'Critical Asset'\n  - tag: development\n    sla: 'Non-Critical Asset'\n")).unwrap();
        assert_eq!(config.tag_mappings[0].tag, "production");
        for rules in [
            "[{tag: '', sla: 'Critical Asset'}]",
            "[{tag: production, sla: Missing}]",
            "[{tag: production, sla: 'Critical Asset', typo: true}]",
            "[{tag: production}]",
            "[{tag: production, sla: 'Critical Asset'}, {tag: ' production ', sla: 'Non-Critical Asset'}]",
        ] {
            assert!(SlaConfig::parse(&format!("{base}\ntag_mappings: {rules}")).is_err(), "{rules}");
        }
        let mappings = SlaMappings {
            device_values: BTreeMap::from([("high".into(), 3)]),
            tags: vec![("production".into(), 1), ("development".into(), 2)],
        };
        assert_eq!(
            mappings.selected_id(&["development".into(), "production".into()], Some("high")),
            Some(1)
        );
        assert_eq!(mappings.selected_id(&["development".into()], None), Some(2));
        assert_eq!(
            mappings.selected_id(&["Production".into()], Some("high")),
            Some(3)
        );
        assert_eq!(mappings.selected_id(&[], None), None);
    }

    #[tokio::test]
    async fn resolved_tag_ids_preserve_configuration_order() {
        use crate::test_support::{spawn_scripted_dojo, test_config, test_http};
        let base_config = CONFIG.split("tag_mappings:").next().unwrap();
        let config = SlaConfig::parse(&format!("{base_config}\ntag_mappings:\n  - tag: development\n    sla: 'Non-Critical Asset'\n  - tag: production\n    sla: 'Critical Asset'\n")).unwrap();
        let body = r#"{"results":[{"id":10,"name":"Critical Asset"},{"id":20,"name":"Non-Critical Asset"}],"next":null}"#;
        let (base, log) = spawn_scripted_dojo(vec![(200, body), (200, body)]);
        let dojo = DojoClient::new(test_http(), &test_config(&base));
        let mappings = config.ensure(&dojo).await.unwrap();
        assert_eq!(
            mappings.tags,
            [("development".into(), 20), ("production".into(), 10)]
        );
        assert_eq!(
            mappings.selected_id(&["production".into(), "development".into()], Some("high")),
            Some(20)
        );
        assert_eq!(mappings.selected_id(&[], Some("high")), Some(10));
        assert_eq!(log.lock().unwrap().len(), 2);
    }

    #[test]
    fn mapping_and_patches_are_idempotent() {
        let mappings = BTreeMap::from([("medium".into(), 1), ("high".into(), 2)]);
        assert_eq!(mapped_id(&mappings, Some("Normal")), Some(1));
        assert_eq!(mapped_id(&mappings, Some("High")), Some(2));
        assert_eq!(mapped_id(&mappings, None), None);
        assert_eq!(mapped_id(&mappings, Some("unknown")), None);
        assert_eq!(mapped_id(&mappings, Some("low")), None);
        assert_eq!(
            Value::Object(product_patch(&json!({"sla_configuration": 9}), Some(2))),
            json!({"sla_configuration": 2})
        );
        for current in [
            json!({"sla_configuration": 2}),
            json!({"sla_configuration": {"id": 2}}),
        ] {
            assert!(product_patch(&current, Some(2)).is_empty());
        }
        assert!(product_patch(&json!({"sla_configuration": 9}), None).is_empty());
    }
}
