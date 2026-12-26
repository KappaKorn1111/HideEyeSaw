//! Detection rule metadata, pre-execution validation, and evidence-linked results.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Detection validation and execution errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DetectionError {
    /// Required rule field missing.
    #[error("missing rule field: {0}")]
    MissingField(&'static str),
    /// Rule failed pre-execution validation.
    #[error("rule validation failed: {0}")]
    InvalidRule(String),
    /// Rule references a prohibited capability.
    #[error("prohibited capability in rule: {0}")]
    ProhibitedCapability(String),
}

/// Supported detection rule formats under HideEyeSaw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFormat {
    /// Sigma rule.
    Sigma,
    /// Custom HideEyeSaw rule under `rules/custom/`.
    Custom,
}

/// Detection rule metadata used before any execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadata {
    /// Rule identifier.
    pub rule_id: String,
    /// Human-readable title.
    pub title: String,
    /// Format.
    pub format: RuleFormat,
    /// Semantic version of the rule.
    pub version: String,
    /// Severity label (`informational`..=`critical`).
    pub severity: String,
    /// Author or owning team.
    pub author: String,
    /// Tags (defensive only).
    pub tags: Vec<String>,
    /// Whether the rule requires human approval before enablement.
    pub requires_approval: bool,
}

const PROHIBITED_TAGS: &[&str] = &[
    "offensive",
    "exploit",
    "c2",
    "credential-theft",
    "persistence-implant",
    "exfiltration",
];

impl RuleMetadata {
    /// Validate rule metadata before execution or enablement.
    ///
    /// # Errors
    /// Returns [`DetectionError`] when the rule is incomplete or prohibited.
    pub fn validate_pre_execution(&self) -> Result<(), DetectionError> {
        for (name, value) in [
            ("rule_id", self.rule_id.as_str()),
            ("title", self.title.as_str()),
            ("version", self.version.as_str()),
            ("severity", self.severity.as_str()),
            ("author", self.author.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(DetectionError::MissingField(name));
            }
        }
        match self.severity.as_str() {
            "informational" | "low" | "medium" | "high" | "critical" => {}
            other => {
                return Err(DetectionError::InvalidRule(format!(
                    "unsupported severity '{other}'"
                )));
            }
        }
        for tag in &self.tags {
            let normalized = tag.to_ascii_lowercase();
            if PROHIBITED_TAGS
                .iter()
                .any(|prohibited| normalized.contains(prohibited))
            {
                return Err(DetectionError::ProhibitedCapability(tag.clone()));
            }
        }
        Ok(())
    }
}

/// Detection result linked to evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionResult {
    /// Result identifier.
    pub result_id: String,
    /// Rule that produced the result.
    pub rule_id: String,
    /// Evidence identifiers supporting the detection.
    pub evidence_ids: Vec<String>,
    /// Matched indicator summary (facts only).
    pub matched_indicators: Vec<String>,
    /// Confidence contribution hint in \[0.0, 1.0\] scaled to percent later.
    pub rule_agreement_score: u8,
    /// UTC timestamp.
    pub detected_at: DateTime<Utc>,
}

impl DetectionResult {
    /// Build a detection result after the rule has passed pre-execution validation.
    ///
    /// # Errors
    /// Returns [`DetectionError`] when linkage is incomplete.
    pub fn from_validated_rule(
        result_id: impl Into<String>,
        rule: &RuleMetadata,
        evidence_ids: Vec<String>,
        matched_indicators: Vec<String>,
        rule_agreement_score: u8,
    ) -> Result<Self, DetectionError> {
        rule.validate_pre_execution()?;
        if evidence_ids.is_empty() {
            return Err(DetectionError::InvalidRule(
                "detection results must link at least one evidence id".into(),
            ));
        }
        if rule_agreement_score > 100 {
            return Err(DetectionError::InvalidRule(
                "rule_agreement_score must be <= 100".into(),
            ));
        }
        Ok(Self {
            result_id: result_id.into(),
            rule_id: rule.rule_id.clone(),
            evidence_ids,
            matched_indicators,
            rule_agreement_score,
            detected_at: Utc::now(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_rule() -> RuleMetadata {
        RuleMetadata {
            rule_id: "DET-001".into(),
            title: "Suspicious packed binary".into(),
            format: RuleFormat::Sigma,
            version: "1.0.0".into(),
            severity: "high".into(),
            author: "detections".into(),
            tags: vec!["malware-research".into(), "defense".into()],
            requires_approval: false,
        }
    }

    #[test]
    fn validates_clean_rule() {
        valid_rule()
            .validate_pre_execution()
            .expect("valid rule should pass");
    }

    #[test]
    fn rejects_prohibited_capability_tag() {
        let mut rule = valid_rule();
        rule.tags.push("credential-theft".into());
        let err = rule
            .validate_pre_execution()
            .expect_err("prohibited tag must fail");
        assert!(matches!(err, DetectionError::ProhibitedCapability(_)));
    }

    #[test]
    fn builds_evidence_linked_result() {
        let rule = valid_rule();
        let result = DetectionResult::from_validated_rule(
            "res-1",
            &rule,
            vec!["ev-1".into()],
            vec!["sha256-match".into()],
            80,
        )
        .unwrap();
        assert_eq!(result.rule_id, "DET-001");
        assert_eq!(result.evidence_ids.len(), 1);
    }

    #[test]
    fn rejects_result_without_evidence() {
        let err = DetectionResult::from_validated_rule(
            "res-1",
            &valid_rule(),
            vec![],
            vec!["x".into()],
            50,
        )
        .expect_err("missing evidence must fail");
        assert!(matches!(err, DetectionError::InvalidRule(_)));
    }
}
