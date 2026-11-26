use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeceptionAxis {
    Clock,
    Mac,
    CpuId,
    Fingerprint,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default = "deception_default")]
pub struct DeceptionProfile {
    pub frozen_clock: i64,
    pub mac: String,
    pub hide_virt_bits: bool,
    #[serde(default)]
    pub device_fingerprint: HashMap<String, String>,
}

fn deception_default() -> DeceptionProfile {
    DeceptionProfile {
        frozen_clock: 1_735_689_600,
        mac: "3C:5A:B4:11:22:33".into(),
        hide_virt_bits: true,
        device_fingerprint: HashMap::new(),
    }
}

impl DeceptionProfile {
    pub fn default_profile() -> Self {
        deception_default()
    }

    pub fn axes(&self) -> Vec<DeceptionAxis> {
        let mut v = vec![DeceptionAxis::Clock, DeceptionAxis::Mac, DeceptionAxis::CpuId];
        if !self.device_fingerprint.is_empty() {
            v.push(DeceptionAxis::Fingerprint);
        }
        v
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationFlag {
    NoNetwork,
    NoPersistence,
    MemoryCap,
    ProcessLock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default = "isolation_default")]
pub struct IsolationPolicy {
    #[serde(default)]
    pub flags: Vec<IsolationFlag>,
    pub memory_cap_mb: u32,
}

fn isolation_default() -> IsolationPolicy {
    IsolationPolicy {
        flags: vec![
            IsolationFlag::NoNetwork,
            IsolationFlag::NoPersistence,
            IsolationFlag::MemoryCap,
            IsolationFlag::ProcessLock,
        ],
        memory_cap_mb: 512,
    }
}

impl IsolationPolicy {
    pub fn strict() -> Self {
        isolation_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVector {
    CpuIdVirt,
    ClockDrift,
    MacVendor,
    DeviceFingerprint,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeHit {
    pub vector: ProbeVector,
    pub evaded: bool,
    pub detail: String,
}

fn null_default<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let v = Option::<Vec<T>>::deserialize(deserializer)?;
    Ok(v.unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BehaviorRecord {
    #[serde(default)]
    pub sample: String,
    pub interaction: crate::model::Interaction,
    #[serde(default, deserialize_with = "null_default")]
    pub probe_hits: Vec<ProbeHit>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxReport {
    pub sample: String,
    pub isolation: IsolationPolicy,
    pub deception_axes: Vec<DeceptionAxis>,
    pub records: Vec<BehaviorRecord>,
    pub report: crate::search::SearchReport,
    pub summary: HashMap<crate::model::AnomalyClass, u32>,
}

pub struct SandboxSession {
    pub model: crate::model::ProtocolModel,
    pub deception: DeceptionProfile,
    pub isolation: IsolationPolicy,
}

impl SandboxSession {
    pub fn new(
        model: crate::model::ProtocolModel,
        deception: DeceptionProfile,
        isolation: IsolationPolicy,
    ) -> Self {
        SandboxSession {
            model,
            deception,
            isolation,
        }
    }

    pub fn run(&self, samples: Vec<BehaviorRecord>) -> SandboxReport {
        let sim = crate::search::Simulator::new(self.model.clone());
        let mut space = crate::model::BehaviorSpace::new(self.model.clone());
        let mut traces = Vec::new();
        for record in &samples {
            space.add_interaction(record.interaction.clone());
            let trace = sim.run(&record.interaction);
            space.register_trace(trace.clone());
            traces.push(trace);
        }
        let report = crate::search::SearchReport {
            total_candidates: samples.len(),
            tested: samples.len(),
            triggered: traces,
        };
        SandboxReport {
            sample: samples.first().map(|s| s.sample.clone()).unwrap_or_default(),
            isolation: self.isolation.clone(),
            deception_axes: self.deception.axes(),
            records: samples,
            report,
            summary: space.summary(),
        }
    }

    pub fn probe_evasion(&self, hits: &[ProbeHit]) -> usize {
        hits.iter().filter(|h| h.evasion_evaded()).count()
    }
}

impl ProbeHit {
    pub fn evasion_evaded(&self) -> bool {
        self.evaded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BehaviorRecord {
        BehaviorRecord {
            sample: "a.exe".into(),
            interaction: crate::model::Interaction {
                id: 1,
                steps: vec![crate::model::Step {
                    actor: crate::model::Role::Client,
                    kind: crate::model::StepKind::Action,
                    ref_id: 10,
                    payload: Some("GET /".into()),
                }],
            },
            probe_hits: vec![ProbeHit {
                vector: ProbeVector::CpuIdVirt,
                evaded: true,
                detail: "cpuid leaf 1 bit 31 masked".into(),
            }],
        }
    }

    fn model() -> crate::model::ProtocolModel {
        crate::model::ProtocolModel {
            name: "win".into(),
            version: "1".into(),
            states: vec![
                crate::model::State {
                    id: 0,
                    label: "idle".into(),
                    terminal: false,
                },
                crate::model::State {
                    id: 1,
                    label: "running".into(),
                    terminal: true,
                },
            ],
            actions: vec![crate::model::Action {
                id: 10,
                label: "exec".into(),
                fields: vec!["cmd".into()],
            }],
            rules: vec![crate::model::Rule {
                from: 0,
                to: 1,
                trigger: 10,
                actor: crate::model::Role::Client,
                guard: None,
            }],
            max_payload: 1024,
        }
    }

    #[test]
    fn strict_policy_has_all_flags() {
        let p = IsolationPolicy::strict();
        assert_eq!(p.flags.len(), 4);
        assert_eq!(p.memory_cap_mb, 512);
    }

    #[test]
    fn default_profile_uses_four_axes_when_fingerprint_set() {
        let mut d = DeceptionProfile::default_profile();
        d.device_fingerprint.insert("gpu".into(), "nvidia".into());
        assert_eq!(d.axes().len(), 4);
    }

    #[test]
    fn session_runs_sample_and_counts_probes() {
        let s = SandboxSession::new(model(), DeceptionProfile::default_profile(), IsolationPolicy::strict());
        let hits = vec![
            ProbeHit {
                vector: ProbeVector::ClockDrift,
                evaded: true,
                detail: "frozen clock".into(),
            },
            ProbeHit {
                vector: ProbeVector::MacVendor,
                evaded: false,
                detail: "vmware prefix seen".into(),
            },
        ];
        let rep = s.run(vec![sample()]);
        assert_eq!(rep.report.tested, 1);
        assert_eq!(s.probe_evasion(&hits), 1);
    }

    #[test]
    fn report_serializes() {
        let s = SandboxSession::new(model(), DeceptionProfile::default_profile(), IsolationPolicy::strict());
        let rep = s.run(vec![sample()]);
        let v = serde_json::to_value(&rep).unwrap();
        assert!(v.get("deception_axes").is_some());
        assert!(v.get("report").is_some());
    }
}
