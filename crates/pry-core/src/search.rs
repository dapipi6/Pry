use crate::model::{
    Anomaly, AnomalyClass, BehaviorSpace, Finding, Interaction, Mutation, MutationOp, ProtocolModel,
    Role, Severity, Step, StepKind, Trace,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    UnrecognizedAction,
    GuardFailure,
    TerminalState,
    OversizedPayload,
}

impl TransitionError {
    fn to_anomaly(&self, step_index: usize, detail: &str) -> Anomaly {
        let (class, severity) = match self {
            TransitionError::UnrecognizedAction => (
                AnomalyClass::ProtocolViolation,
                Severity::High,
            ),
            TransitionError::GuardFailure => (AnomalyClass::Authz, Severity::High),
            TransitionError::TerminalState => (
                AnomalyClass::StateReachability,
                Severity::Medium,
            ),
            TransitionError::OversizedPayload => (
                AnomalyClass::Resource,
                Severity::Critical,
            ),
        };
        Anomaly {
            step_index,
            class,
            severity,
            detail: detail.to_string(),
        }
    }
}

pub struct Simulator {
    model: ProtocolModel,
}

impl Simulator {
    pub fn new(model: ProtocolModel) -> Self {
        Self { model }
    }

    fn current_state(&self, state_id: u8) -> Option<&crate::model::State> {
        self.model.states.iter().find(|s| s.id == state_id)
    }

    fn run_step(
        &self,
        current: u8,
        step: &crate::model::Step,
        _step_index: usize,
    ) -> Result<u8, TransitionError> {
        let state = self.current_state(current);
        let state = state.ok_or(TransitionError::TerminalState)?;
        if state.terminal {
            return Err(TransitionError::TerminalState);
        }

        let expected_actor = match step.kind {
            StepKind::Action => step.actor,
            StepKind::Mutate => Role::Client,
        };
        let mut matches = self
            .model
            .rules
            .iter()
            .filter(|r| {
                r.from == current && r.trigger == step.ref_id && r.actor == expected_actor
            })
            .collect::<Vec<_>>();

        if matches.is_empty() {
            return Err(TransitionError::UnrecognizedAction);
        }
        if matches.len() > 1 {
            let payload_ok = |r: &crate::model::Rule| {
                r.guard
                    .as_ref()
                    .map(|g| step.payload.as_deref().map(|p| p.contains(g)).unwrap_or(false))
                    .unwrap_or(true)
            };
            let mut preferred: Vec<_> = matches.iter().filter(|r| payload_ok(r)).collect();
            if !preferred.is_empty() {
                preferred.sort_by(|a, b| a.to.cmp(&b.to));
                let rule = preferred[0];
                if step.kind == StepKind::Action {
                    if let Some(text) = &step.payload {
                        if text.len() > self.model.max_payload {
                            return Err(TransitionError::OversizedPayload);
                        }
                    }
                }
                return Ok(rule.to);
            }
            matches.sort_by(|a, b| a.to.cmp(&b.to));
        }
        let rule = matches[0];
        if let Some(guard) = &rule.guard {
            if !step.payload.as_deref().map(|p| p.contains(guard)).unwrap_or(false) {
                return Err(TransitionError::GuardFailure);
            }
        }

        if step.kind == StepKind::Action {
            if let Some(text) = &step.payload {
                if text.len() > self.model.max_payload {
                    return Err(TransitionError::OversizedPayload);
                }
            }
        }
        Ok(rule.to)
    }

    pub fn run(&self, interaction: &Interaction) -> Trace {
        let mut findings: Vec<Finding> = Vec::new();
        let mut current: u8 = 0;
        let mut failed = false;

        for (i, step) in interaction.steps.iter().enumerate() {
            match self.run_step(current, step, i) {
                Ok(next) => current = next,
                Err(err) => {
                    findings.push(Finding {
                        interaction_id: interaction.id,
                        anomalies: vec![err.to_anomaly(
                            i,
                            &format!("step {i}: action {} rejected", step.ref_id),
                        )],
                    });
                    current = 0;
                    failed = true;
                    break;
                }
            }
        }

        let is_terminal = self.current_state(current).map(|s| s.terminal).unwrap_or(false);
        let step_count = interaction.steps.len();

        if !failed && !is_terminal && step_count >= 4 {
            let hops = (step_count as u32) / 2;
            findings.push(Finding {
                interaction_id: interaction.id,
                anomalies: vec![Anomaly {
                    step_index: step_count.saturating_sub(1),
                    class: AnomalyClass::StateReachability,
                    severity: Severity::Medium,
                    detail: format!(
                        "non-terminating state {current} after {hops} state hops"
                    ),
                }],
            });
        }

        Trace {
            protocol: self.model.name.clone(),
            interaction_id: interaction.id,
            final_state: Some(current),
            findings,
        }
    }
}

pub fn apply_mutation(interaction: &Interaction, m: &Mutation) -> Option<Interaction> {
    let mut steps = interaction.steps.clone();

    if m.op == MutationOp::Inject {
        let ref_id = m
            .extra
            .as_ref()
            .and_then(|e| e.parse::<u32>().ok())
            .unwrap_or(9999);
        let injected = Step {
            actor: Role::Client,
            kind: StepKind::Mutate,
            ref_id,
            payload: m.extra.clone(),
        };
        let pos = m.target_step.min(steps.len());
        steps.insert(pos, injected);
        return Some(Interaction {
            id: interaction.id,
            steps,
        });
    }

    if m.target_step >= steps.len() {
        return None;
    }

    match m.op {
        MutationOp::Reorder => {
            if steps.len() < 2 {
                return None;
            }
            let j = (m.target_step + 1) % steps.len();
            steps.swap(m.target_step, j);
        }
        MutationOp::Drop => {
            steps.remove(m.target_step);
        }
        MutationOp::Duplicate => {
            let step = steps.get(m.target_step)?.clone();
            steps.insert(m.target_step, step);
        }
        MutationOp::CorruptField => {
            let step = steps.get_mut(m.target_step)?;
            let original = step.payload.clone().unwrap_or_default();
            let corrupted = original
                .chars()
                .map(|c| if c == 'a' { 'Z' } else { c })
                .collect::<String>();
            step.payload = Some(corrupted);
        }
        MutationOp::Oversize => {
            let step = steps.get_mut(m.target_step)?;
            let base = step.payload.clone().unwrap_or_default();
            let extra = "x".repeat(4096);
            step.payload = Some(format!("{base}{extra}"));
        }
        MutationOp::Inject => unreachable!(),
    }
    Some(Interaction {
        id: interaction.id,
        steps,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchReport {
    pub total_candidates: usize,
    pub tested: usize,
    pub triggered: Vec<Trace>,
}

pub fn directed_search(
    space: &mut BehaviorSpace,
    seed: &Interaction,
    mutators: &[Mutation],
) -> SearchReport {
    let sim = Simulator::new(space.model.clone());
    let mut tested = 0usize;
    let mut triggered: Vec<Trace> = Vec::new();

    let original = sim.run(seed);
    if !original.findings.is_empty() {
        triggered.push(original);
    }
    tested += 1;

    for m in mutators {
        if let Some(candidate) = apply_mutation(seed, m) {
            let trace = sim.run(&candidate);
            tested += 1;
            if !trace.findings.is_empty() {
                space.add_interaction(candidate.clone());
                space.register_trace(trace.clone());
                triggered.push(trace);
            }
        }
    }

    SearchReport {
        total_candidates: mutators.len(),
        tested,
        triggered,
    }
}

pub fn fitness(trace: &Trace) -> u32 {
    trace
        .findings
        .iter()
        .flat_map(|f| f.anomalies.iter())
        .map(|a| match a.severity {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        })
        .sum()
}

pub fn all_mutations(seed: &Interaction) -> Vec<Mutation> {
    let mut out = Vec::new();
    let ops = [
        MutationOp::Reorder,
        MutationOp::Drop,
        MutationOp::Duplicate,
        MutationOp::CorruptField,
        MutationOp::Oversize,
        MutationOp::Inject,
    ];
    let steps = if seed.steps.is_empty() { 1 } else { seed.steps.len() };
    for &op in &ops {
        for target in 0..steps {
            out.push(Mutation {
                op,
                target_step: target,
                extra: None,
            });
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub mutation: Mutation,
    pub fitness: u32,
    pub trigger: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvolutionReport {
    pub generations: usize,
    pub population: usize,
    pub tested: usize,
    pub best: Vec<Candidate>,
}

pub fn evolve(
    space: &mut BehaviorSpace,
    seed: &Interaction,
    generations: usize,
    population: usize,
) -> EvolutionReport {
    let sim = Simulator::new(space.model.clone());
    let mut tested = 0usize;

    let mut pool: Vec<Candidate> = all_mutations(seed)
        .into_iter()
        .map(|m| {
            let candidate = apply_mutation(seed, &m).unwrap_or_else(|| seed.clone());
            let trace = sim.run(&candidate);
            tested += 1;
            Candidate {
                mutation: m,
                fitness: fitness(&trace),
                trigger: !trace.findings.is_empty(),
            }
        })
        .collect();

    let mut gen = generations;

    pool.sort_by(|a, b| b.fitness.cmp(&a.fitness));
    pool.truncate(population.max(1));

    while gen > 0 {
        let elites: Vec<Mutation> = pool.iter().take(2).map(|c| c.mutation.clone()).collect();
        let mut next: Vec<Candidate> = Vec::new();

        let space = all_mutations(seed);
        for i in 0..population {
            let child = if i % 3 == 0 && !elites.is_empty() {
                elites.get(i % elites.len()).cloned().unwrap_or_else(|| space[i % space.len()].clone())
            } else {
                space[i % space.len()].clone()
            };
            let candidate = apply_mutation(seed, &child).unwrap_or_else(|| seed.clone());
            let trace = sim.run(&candidate);
            tested += 1;
            next.push(Candidate {
                mutation: child,
                fitness: fitness(&trace),
                trigger: !trace.findings.is_empty(),
            });
        }

        next.sort_by(|a, b| b.fitness.cmp(&a.fitness));
        next.truncate(population.max(1));
        pool = next;
        gen -= 1;
    }

    for c in &pool {
        if c.trigger {
            if let Some(candidate) = apply_mutation(seed, &c.mutation) {
                let trace = sim.run(&candidate);
                space.add_interaction(candidate);
                space.register_trace(trace);
            }
        }
    }

    EvolutionReport {
        generations,
        population: population.max(1),
        tested,
        best: pool,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Quick,
    Standard,
    Deep,
    Evasion,
}

impl Preset {
    pub fn parse(s: &str) -> Option<Preset> {
        match s {
            "quick" => Some(Preset::Quick),
            "standard" => Some(Preset::Standard),
            "deep" => Some(Preset::Deep),
            "evasion" => Some(Preset::Evasion),
            _ => None,
        }
    }

    pub fn isolation(&self) -> crate::sandbox::IsolationPolicy {
        let flags = match self {
            Preset::Quick => vec![crate::sandbox::IsolationFlag::NoNetwork,
                crate::sandbox::IsolationFlag::MemoryCap],
            _ => vec![
                crate::sandbox::IsolationFlag::NoNetwork,
                crate::sandbox::IsolationFlag::NoPersistence,
                crate::sandbox::IsolationFlag::MemoryCap,
                crate::sandbox::IsolationFlag::ProcessLock,
            ],
        };
        crate::sandbox::IsolationPolicy {
            flags,
            memory_cap_mb: match self {
                Preset::Quick => 256,
                Preset::Standard => 512,
                Preset::Deep => 1024,
                Preset::Evasion => 512,
            },
        }
    }

    pub fn deception(&self) -> crate::sandbox::DeceptionProfile {
        let base = crate::sandbox::DeceptionProfile::default_profile();
        let mut d = base;
        if matches!(self, Preset::Deep | Preset::Evasion) {
            d.device_fingerprint.insert("gpu".into(), "nvidia-gt1030".into());
            d.device_fingerprint.insert("serial".into(), "WD-XYZ".into());
        }
        if matches!(self, Preset::Evasion) {
            d.hide_virt_bits = true;
        }
        d
    }

    pub fn generations(&self) -> usize {
        match self {
            Preset::Quick => 0,
            Preset::Standard => 4,
            Preset::Deep => 12,
            Preset::Evasion => 6,
        }
    }

    pub fn population(&self) -> usize {
        match self {
            Preset::Quick => 8,
            Preset::Standard => 16,
            Preset::Deep => 32,
            Preset::Evasion => 16,
        }
    }
}
