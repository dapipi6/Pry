use serde::Serialize;
use std::collections::HashMap;

use crate::model::{Anomaly, Interaction, Severity};

#[derive(Debug, Clone, Serialize)]
pub struct Feature {
    pub name: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Attribution {
    pub interaction_id: u32,
    pub root_cause: String,
    pub features: Vec<Feature>,
    pub confidence: f64,
}

fn step_feature(step_index: usize) -> Feature {
    Feature {
        name: format!("step_{step_index}"),
        weight: 1.0,
    }
}

fn severity_feature(sev: Severity) -> Feature {
    Feature {
        name: format!("severity_{}", sev.as_str()),
        weight: match sev {
            Severity::Low => 0.2,
            Severity::Medium => 0.4,
            Severity::High => 0.7,
            Severity::Critical => 1.0,
        },
    }
}

fn class_feature(class: &str) -> Feature {
    Feature {
        name: format!("class_{class}"),
        weight: 0.5,
    }
}

pub fn attribute(trace_findings: &[Vec<Anomaly>], interaction: &Interaction) -> Vec<Attribution> {
    let mut out: Vec<Attribution> = Vec::new();
    let total = trace_findings.len();

    for (i, findings) in trace_findings.iter().enumerate() {
        if findings.is_empty() {
            continue;
        }

        let mut features: Vec<Feature> = Vec::new();
        let mut weight_sum = 0.0f64;

        for anomaly in findings {
            features.push(step_feature(anomaly.step_index));
            features.push(severity_feature(anomaly.severity));
            features.push(class_feature(anomaly.class.as_str()));
            weight_sum += 1.0;
        }

        let root_cause = root_cause_label(findings);
        let confidence = confidence_score(total, i, weight_sum);

        out.push(Attribution {
            interaction_id: interaction.id,
            root_cause,
            features,
            confidence,
        });
    }
    out
}

fn root_cause_label(findings: &[Anomaly]) -> String {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for a in findings {
        *counts.entry(a.class.as_str()).or_insert(0) += 1;
    }
    let mut top: Vec<_> = counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    match top.first() {
        Some((label, _)) => label.to_string(),
        None => "unknown".to_string(),
    }
}

fn confidence_score(total: usize, index: usize, weight_sum: f64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let positional = 1.0 - (index as f64 / total as f64) * 0.5;
    let mass = (weight_sum / 10.0).min(1.0);
    positional * 0.6 + mass * 0.4
}
