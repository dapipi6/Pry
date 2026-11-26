use serde_json::json;

use crate::model::{Anomaly, BehaviorSpace, Trace};
use crate::search::SearchReport;

pub fn space_snapshot(space: &BehaviorSpace) -> serde_json::Value {
    let summary = space.summary();
    json!({
        "protocol": space.model.name,
        "version": space.model.version,
        "state_count": space.model.states.len(),
        "action_count": space.model.actions.len(),
        "rule_count": space.model.rules.len(),
        "interaction_count": space.interactions.len(),
        "trace_count": space.traces.len(),
        "anomaly_summary": serialize_summary(&summary),
    })
}

fn serialize_summary(
    m: &std::collections::HashMap<crate::model::AnomalyClass, u32>,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    for (k, v) in m {
        obj.insert(k.as_str().to_string(), json!(v));
    }
    obj.into()
}

pub fn report_json(report: &SearchReport) -> serde_json::Value {
    let triggered: Vec<serde_json::Value> = report
        .triggered
        .iter()
        .map(|t| trace_to_json(t))
        .collect();
    json!({
        "tested": report.tested,
        "total_candidates": report.total_candidates,
        "triggered_count": triggered.len(),
        "triggered": triggered,
    })
}

pub fn sandbox_report_json(
    report: &crate::sandbox::SandboxReport,
) -> serde_json::Value {
    let records = serde_json::to_value(&report.records).unwrap_or(serde_json::Value::Null);
    let evaded = report
        .records
        .iter()
        .flat_map(|r| r.probe_hits.iter())
        .filter(|h| h.evaded)
        .count();
    let total = report
        .records
        .iter()
        .map(|r| r.probe_hits.len())
        .sum::<usize>();
    json!({
        "sample": report.sample,
        "deception_axes": report.deception_axes,
        "isolation_flags": report.isolation.flags,
        "memory_cap_mb": report.isolation.memory_cap_mb,
        "records": records,
        "probes_evaded": evaded,
        "probes_total": total,
        "report": report_json(&report.report),
        "anomaly_summary": serialize_summary(&report.summary),
    })
}

pub fn trace_to_json(trace: &Trace) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = trace
        .findings
        .iter()
        .map(|f| {
            let anomalies: Vec<serde_json::Value> = f.anomalies.iter().map(anomaly_json).collect();
            json!({
                "interaction_id": f.interaction_id,
                "anomalies": anomalies,
            })
        })
        .collect();
    json!({
        "protocol": trace.protocol,
        "interaction_id": trace.interaction_id,
        "final_state": trace.final_state,
        "findings": findings,
    })
}

fn anomaly_json(a: &Anomaly) -> serde_json::Value {
    json!({
        "step_index": a.step_index,
        "class": a.class.as_str(),
        "severity": a.severity.as_str(),
        "detail": a.detail,
    })
}
