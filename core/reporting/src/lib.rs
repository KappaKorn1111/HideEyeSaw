//! Report model separating facts, inferences, uncertainty, and AI-assisted labels.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Reporting errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReportingError {
    /// Report failed validation.
    #[error("invalid report: {0}")]
    Invalid(String),
}

/// Provenance of a statement in a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    /// Directly observed fact from evidence.
    Fact,
    /// Human or algorithmic inference.
    Inference,
    /// Explicit uncertainty / unknown.
    Uncertainty,
    /// AI-assisted suggestion (never autonomous authority).
    AiAssisted,
}

/// Individual report statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportStatement {
    /// Statement kind.
    pub kind: StatementKind,
    /// Statement text.
    pub text: String,
    /// Supporting evidence identifiers.
    pub evidence_ids: Vec<String>,
}

/// Analyst / operator report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report identifier.
    pub report_id: String,
    /// Related case identifier.
    pub case_id: String,
    /// Title.
    pub title: String,
    /// Statements grouped by kind.
    pub statements: Vec<ReportStatement>,
    /// Author identity (human).
    pub author_id: String,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
}

impl Report {
    /// Validate that the report separates statement kinds and is well-formed.
    ///
    /// # Errors
    /// Returns [`ReportingError`] when required fields are missing or AI labels misuse authority.
    pub fn validate(&self) -> Result<(), ReportingError> {
        if self.report_id.trim().is_empty() {
            return Err(ReportingError::Invalid("report_id required".into()));
        }
        if self.case_id.trim().is_empty() {
            return Err(ReportingError::Invalid("case_id required".into()));
        }
        if self.title.trim().is_empty() {
            return Err(ReportingError::Invalid("title required".into()));
        }
        if self.author_id.trim().is_empty() {
            return Err(ReportingError::Invalid("author_id required".into()));
        }
        if self.statements.is_empty() {
            return Err(ReportingError::Invalid(
                "at least one statement required".into(),
            ));
        }
        for statement in &self.statements {
            if statement.text.trim().is_empty() {
                return Err(ReportingError::Invalid("statement text required".into()));
            }
            if statement.kind == StatementKind::Fact && statement.evidence_ids.is_empty() {
                return Err(ReportingError::Invalid(
                    "fact statements must cite evidence".into(),
                ));
            }
            let lower = statement.text.to_ascii_lowercase();
            if statement.kind == StatementKind::AiAssisted
                && (lower.contains("approved") || lower.contains("authorized remediation"))
            {
                return Err(ReportingError::Invalid(
                    "AI-assisted statements must not claim approval authority".into(),
                ));
            }
        }
        Ok(())
    }

    /// Serialize the report to JSON.
    ///
    /// # Errors
    /// Returns [`ReportingError`] when validation or serialization fails.
    pub fn to_json(&self) -> Result<String, ReportingError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|err| ReportingError::Invalid(err.to_string()))
    }

    /// Serialize the report to Markdown with explicit section labels.
    ///
    /// # Errors
    /// Returns [`ReportingError`] when validation fails.
    pub fn to_markdown(&self) -> Result<String, ReportingError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.title));
        out.push_str(&format!("- Report ID: `{}`\n", self.report_id));
        out.push_str(&format!("- Case ID: `{}`\n", self.case_id));
        out.push_str(&format!("- Author: `{}`\n", self.author_id));
        out.push_str(&format!(
            "- Created: `{}`\n\n",
            self.created_at.to_rfc3339()
        ));

        for (heading, kind) in [
            ("Facts", StatementKind::Fact),
            ("Inferences", StatementKind::Inference),
            ("Uncertainty", StatementKind::Uncertainty),
            ("AI-Assisted Labels", StatementKind::AiAssisted),
        ] {
            out.push_str(&format!("## {heading}\n\n"));
            let items: Vec<_> = self
                .statements
                .iter()
                .filter(|statement| statement.kind == kind)
                .collect();
            if items.is_empty() {
                out.push_str("_None._\n\n");
                continue;
            }
            for item in items {
                out.push_str(&format!("- {}\n", item.text));
                if !item.evidence_ids.is_empty() {
                    out.push_str(&format!("  - Evidence: {}\n", item.evidence_ids.join(", ")));
                }
            }
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> Report {
        Report {
            report_id: "rep-1".into(),
            case_id: "CASE-001".into(),
            title: "Initial triage".into(),
            author_id: "analyst-1".into(),
            created_at: Utc::now(),
            statements: vec![
                ReportStatement {
                    kind: StatementKind::Fact,
                    text: "SHA-256 matched known lab sample catalog entry".into(),
                    evidence_ids: vec!["ev-1".into()],
                },
                ReportStatement {
                    kind: StatementKind::Inference,
                    text: "Packer behavior is consistent with prior family X".into(),
                    evidence_ids: vec!["ev-1".into()],
                },
                ReportStatement {
                    kind: StatementKind::Uncertainty,
                    text: "Command-and-control destination remains unconfirmed".into(),
                    evidence_ids: vec![],
                },
                ReportStatement {
                    kind: StatementKind::AiAssisted,
                    text: "Suggested next detection rule candidates for analyst review".into(),
                    evidence_ids: vec![],
                },
            ],
        }
    }

    #[test]
    fn serializes_json_and_markdown() {
        let report = sample_report();
        let json = report.to_json().unwrap();
        assert!(json.contains("\"kind\": \"fact\""));
        let md = report.to_markdown().unwrap();
        assert!(md.contains("## Facts"));
        assert!(md.contains("## AI-Assisted Labels"));
    }

    #[test]
    fn rejects_fact_without_evidence() {
        let mut report = sample_report();
        report.statements[0].evidence_ids.clear();
        assert!(report.validate().is_err());
    }

    #[test]
    fn rejects_ai_claiming_approval() {
        let mut report = sample_report();
        report.statements[3].text = "Remediation approved by model".into();
        assert!(report.validate().is_err());
    }
}
