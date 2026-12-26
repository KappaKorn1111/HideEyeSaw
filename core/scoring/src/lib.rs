//! Priority and confidence scoring per Prompt 01.
//!
//! `priority = severity * confidence * asset_importance`
//!
//! Confidence weights:
//! - 25% evidence provenance
//! - 25% detection-rule agreement
//! - 20% behavioral evidence
//! - 15% timeline coherence
//! - 10% artifact integrity
//! - 5% analyst validation

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Scoring errors.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ScoringError {
    /// A component was outside the allowed range.
    #[error("score component out of bounds: {field}={value} (expected {min}..={max})")]
    OutOfBounds {
        /// Field name.
        field: &'static str,
        /// Provided value.
        value: f64,
        /// Inclusive minimum.
        min: f64,
        /// Inclusive maximum.
        max: f64,
    },
}

/// Fixed Prompt 01 confidence weights (must sum to 1.0).
pub const WEIGHT_EVIDENCE_PROVENANCE: f64 = 0.25;
/// Detection-rule agreement weight.
pub const WEIGHT_DETECTION_RULE_AGREEMENT: f64 = 0.25;
/// Behavioral evidence weight.
pub const WEIGHT_BEHAVIORAL_EVIDENCE: f64 = 0.20;
/// Timeline coherence weight.
pub const WEIGHT_TIMELINE_COHERENCE: f64 = 0.15;
/// Artifact integrity weight.
pub const WEIGHT_ARTIFACT_INTEGRITY: f64 = 0.10;
/// Analyst validation weight.
pub const WEIGHT_ANALYST_VALIDATION: f64 = 0.05;

/// Inputs for confidence calculation. Each factor is in \[0.0, 1.0\].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfidenceFactors {
    /// Evidence provenance quality.
    pub evidence_provenance: f64,
    /// Detection-rule agreement.
    pub detection_rule_agreement: f64,
    /// Behavioral evidence strength.
    pub behavioral_evidence: f64,
    /// Timeline coherence.
    pub timeline_coherence: f64,
    /// Artifact integrity.
    pub artifact_integrity: f64,
    /// Analyst validation.
    pub analyst_validation: f64,
}

/// Full scoring inputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreInput {
    /// Severity in \[0.0, 1.0\].
    pub severity: f64,
    /// Asset importance in \[0.0, 1.0\].
    pub asset_importance: f64,
    /// Confidence factors.
    pub confidence: ConfidenceFactors,
}

/// Computed score outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreOutput {
    /// Weighted confidence in \[0.0, 1.0\].
    pub confidence: f64,
    /// Priority = severity * confidence * asset_importance.
    pub priority: f64,
}

fn ensure_unit_interval(field: &'static str, value: f64) -> Result<(), ScoringError> {
    if !(0.0..=1.0).contains(&value) || value.is_nan() {
        return Err(ScoringError::OutOfBounds {
            field,
            value,
            min: 0.0,
            max: 1.0,
        });
    }
    Ok(())
}

impl ConfidenceFactors {
    /// Compute weighted confidence using Prompt 01 weights.
    ///
    /// # Errors
    /// Returns [`ScoringError::OutOfBounds`] when any factor is outside \[0.0, 1.0\].
    pub fn compute(&self) -> Result<f64, ScoringError> {
        ensure_unit_interval("evidence_provenance", self.evidence_provenance)?;
        ensure_unit_interval("detection_rule_agreement", self.detection_rule_agreement)?;
        ensure_unit_interval("behavioral_evidence", self.behavioral_evidence)?;
        ensure_unit_interval("timeline_coherence", self.timeline_coherence)?;
        ensure_unit_interval("artifact_integrity", self.artifact_integrity)?;
        ensure_unit_interval("analyst_validation", self.analyst_validation)?;

        let confidence = (self.evidence_provenance * WEIGHT_EVIDENCE_PROVENANCE)
            + (self.detection_rule_agreement * WEIGHT_DETECTION_RULE_AGREEMENT)
            + (self.behavioral_evidence * WEIGHT_BEHAVIORAL_EVIDENCE)
            + (self.timeline_coherence * WEIGHT_TIMELINE_COHERENCE)
            + (self.artifact_integrity * WEIGHT_ARTIFACT_INTEGRITY)
            + (self.analyst_validation * WEIGHT_ANALYST_VALIDATION);
        Ok(confidence)
    }
}

/// Compute priority and confidence from scoring inputs.
///
/// # Errors
/// Returns [`ScoringError`] when any input is out of bounds.
pub fn compute_score(input: &ScoreInput) -> Result<ScoreOutput, ScoringError> {
    ensure_unit_interval("severity", input.severity)?;
    ensure_unit_interval("asset_importance", input.asset_importance)?;
    let confidence = input.confidence.compute()?;
    let priority = input.severity * confidence * input.asset_importance;
    Ok(ScoreOutput {
        confidence,
        priority,
    })
}

/// Confirm weights sum to 1.0 within floating-point tolerance.
#[must_use]
pub fn weights_sum_to_one() -> bool {
    let sum = WEIGHT_EVIDENCE_PROVENANCE
        + WEIGHT_DETECTION_RULE_AGREEMENT
        + WEIGHT_BEHAVIORAL_EVIDENCE
        + WEIGHT_TIMELINE_COHERENCE
        + WEIGHT_ARTIFACT_INTEGRITY
        + WEIGHT_ANALYST_VALIDATION;
    (sum - 1.0).abs() < f64::EPSILON * 8.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_are_exact_prompt01_breakdown() {
        assert!((WEIGHT_EVIDENCE_PROVENANCE - 0.25).abs() < f64::EPSILON);
        assert!((WEIGHT_DETECTION_RULE_AGREEMENT - 0.25).abs() < f64::EPSILON);
        assert!((WEIGHT_BEHAVIORAL_EVIDENCE - 0.20).abs() < f64::EPSILON);
        assert!((WEIGHT_TIMELINE_COHERENCE - 0.15).abs() < f64::EPSILON);
        assert!((WEIGHT_ARTIFACT_INTEGRITY - 0.10).abs() < f64::EPSILON);
        assert!((WEIGHT_ANALYST_VALIDATION - 0.05).abs() < f64::EPSILON);
        assert!(weights_sum_to_one());
    }

    #[test]
    fn computes_priority_formula() {
        let input = ScoreInput {
            severity: 0.8,
            asset_importance: 0.5,
            confidence: ConfidenceFactors {
                evidence_provenance: 1.0,
                detection_rule_agreement: 1.0,
                behavioral_evidence: 1.0,
                timeline_coherence: 1.0,
                artifact_integrity: 1.0,
                analyst_validation: 1.0,
            },
        };
        let output = compute_score(&input).unwrap();
        assert!((output.confidence - 1.0).abs() < 1e-12);
        assert!((output.priority - 0.4).abs() < 1e-12);
    }

    #[test]
    fn computes_weighted_confidence() {
        let factors = ConfidenceFactors {
            evidence_provenance: 1.0,      // 0.25
            detection_rule_agreement: 0.0, // 0.00
            behavioral_evidence: 0.5,      // 0.10
            timeline_coherence: 0.0,       // 0.00
            artifact_integrity: 1.0,       // 0.10
            analyst_validation: 0.0,       // 0.00
        };
        let confidence = factors.compute().unwrap();
        assert!((confidence - 0.45).abs() < 1e-12);
    }

    #[test]
    fn rejects_out_of_bounds_severity() {
        let input = ScoreInput {
            severity: 1.5,
            asset_importance: 0.5,
            confidence: ConfidenceFactors {
                evidence_provenance: 1.0,
                detection_rule_agreement: 1.0,
                behavioral_evidence: 1.0,
                timeline_coherence: 1.0,
                artifact_integrity: 1.0,
                analyst_validation: 1.0,
            },
        };
        let err = compute_score(&input).expect_err("oob severity must fail");
        assert!(matches!(
            err,
            ScoringError::OutOfBounds {
                field: "severity",
                ..
            }
        ));
    }

    #[test]
    fn rejects_nan_factor() {
        let factors = ConfidenceFactors {
            evidence_provenance: f64::NAN,
            detection_rule_agreement: 0.0,
            behavioral_evidence: 0.0,
            timeline_coherence: 0.0,
            artifact_integrity: 0.0,
            analyst_validation: 0.0,
        };
        assert!(factors.compute().is_err());
    }
}
