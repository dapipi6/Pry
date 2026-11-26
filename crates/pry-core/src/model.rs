use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Server => "server",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "client" => Role::Client,
            "server" => Role::Server,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub id: u32,
    pub label: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub from: u8,
    pub to: u8,
    pub trigger: u32,
    pub actor: Role,
    pub guard: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub id: u8,
    pub label: String,
    pub terminal: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtocolModel {
    pub name: String,
    pub version: String,
    pub states: Vec<State>,
    pub actions: Vec<Action>,
    pub rules: Vec<Rule>,
    pub max_payload: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepKind {
    Action,
    Mutate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub actor: Role,
    #[serde(default = "default_step_kind")]
    pub kind: StepKind,
    pub ref_id: u32,
    #[serde(default)]
    pub payload: Option<String>,
}

fn default_step_kind() -> StepKind {
    StepKind::Action
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Interaction {
    pub id: u32,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyClass {
    ProtocolViolation,
    StateReachability,
    Timing,
    Resource,
    Authz,
}

impl AnomalyClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            AnomalyClass::ProtocolViolation => "protocol_violation",
            AnomalyClass::StateReachability => "state_reachability",
            AnomalyClass::Timing => "timing",
            AnomalyClass::Resource => "resource",
            AnomalyClass::Authz => "authz",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "protocol_violation" => AnomalyClass::ProtocolViolation,
            "state_reachability" => AnomalyClass::StateReachability,
            "timing" => AnomalyClass::Timing,
            "resource" => AnomalyClass::Resource,
            "authz" => AnomalyClass::Authz,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Anomaly {
    pub step_index: usize,
    pub class: AnomalyClass,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub interaction_id: u32,
    pub anomalies: Vec<Anomaly>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trace {
    pub protocol: String,
    pub interaction_id: u32,
    pub final_state: Option<u8>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorSpace {
    pub model: ProtocolModel,
    pub interactions: Vec<Interaction>,
    pub traces: Vec<Trace>,
}

impl BehaviorSpace {
    pub fn new(model: ProtocolModel) -> Self {
        BehaviorSpace {
            model,
            interactions: Vec::new(),
            traces: Vec::new(),
        }
    }

    pub fn add_interaction(&mut self, interaction: Interaction) {
        self.interactions.push(interaction);
    }

    pub fn register_trace(&mut self, trace: Trace) {
        self.traces.push(trace);
    }

    pub fn find_anomalies(&self, interaction_id: u32) -> Vec<&Anomaly> {
        self.traces
            .iter()
            .filter(|t| t.interaction_id == interaction_id)
            .flat_map(|t| t.findings.iter())
            .flat_map(|f| f.anomalies.iter())
            .collect()
    }

    pub fn summary(&self) -> HashMap<AnomalyClass, u32> {
        let mut out: HashMap<AnomalyClass, u32> = HashMap::new();
        for trace in &self.traces {
            for finding in &trace.findings {
                for a in &finding.anomalies {
                    *out.entry(a.class).or_insert(0) += 1;
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationOp {
    Reorder,
    Drop,
    Duplicate,
    CorruptField,
    Oversize,
    Inject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutation {
    pub op: MutationOp,
    pub target_step: usize,
    pub extra: Option<String>,
}

impl Mutation {
    pub fn describe(&self) -> String {
        match &self.extra {
            Some(e) => format!("{:?}@step{}:{e}", self.op, self.target_step),
            None => format!("{:?}@step{}", self.op, self.target_step),
        }
    }
}
