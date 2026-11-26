use crate::model::{
    Action, AnomalyClass, BehaviorSpace, Interaction, Mutation, MutationOp, ProtocolModel, Role,
    Rule, Severity, State, Step, StepKind,
};

fn test_model() -> ProtocolModel {
    ProtocolModel {
        name: "http2".into(),
        version: "0.9".into(),
        max_payload: 1024,
        states: vec![
            State { id: 0, label: "idle".into(), terminal: false },
            State { id: 1, label: "sending".into(), terminal: false },
            State { id: 2, label: "receiving".into(), terminal: false },
            State { id: 3, label: "closed".into(), terminal: true },
        ],
        actions: vec![
            Action { id: 10, label: "send_head".into(), fields: vec!["method".into(), "path".into()] },
            Action { id: 11, label: "recv_res".into(), fields: vec!["status".into()] },
            Action { id: 12, label: "close".into(), fields: vec![] },
        ],
        rules: vec![
            Rule { from: 0, to: 1, trigger: 10, actor: Role::Client, guard: None },
            Rule { from: 1, to: 2, trigger: 11, actor: Role::Server, guard: None },
            Rule { from: 2, to: 3, trigger: 12, actor: Role::Client, guard: None },
            Rule { from: 0, to: 3, trigger: 12, actor: Role::Client, guard: Some("auth".into()) },
        ],
    }
}

fn seed_interaction() -> Interaction {
    Interaction {
        id: 42,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 10, payload: Some("GET /".into()) },
            Step { actor: Role::Server, kind: StepKind::Action, ref_id: 11, payload: None },
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 12, payload: None },
        ],
    }
}

#[test]
fn valid_path_has_no_findings() {
    let model = test_model();
    let sim = crate::search::Simulator::new(model);
    let seed = seed_interaction();
    let trace = sim.run(&seed);
    assert!(trace.findings.is_empty(), "clean path should have no findings: {:?}", trace.findings);
    assert_eq!(trace.final_state, Some(3));
}

#[test]
fn unknown_action_triggers_protocol_violation() {
    let model = test_model();
    let sim = crate::search::Simulator::new(model);
    let bad = Interaction {
        id: 1,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 99, payload: None },
        ],
    };
    let trace = sim.run(&bad);
    assert_eq!(trace.findings.len(), 1);
    assert_eq!(trace.findings[0].anomalies[0].class, AnomalyClass::ProtocolViolation);
    assert_eq!(trace.final_state, Some(0));
}

#[test]
fn terminal_state_blocks_followup_action() {
    let model = test_model();
    let sim = crate::search::Simulator::new(model);
    let trace = sim.run(&Interaction {
        id: 2,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 10, payload: None },
            Step { actor: Role::Server, kind: StepKind::Action, ref_id: 11, payload: None },
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 12, payload: None },
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 10, payload: None },
        ],
    });
    assert!(trace.findings.iter().any(|f| {
        f.anomalies.iter().any(|a| a.class == AnomalyClass::StateReachability)
    }));
}

#[test]
fn oversized_payload_flags_resource_anomaly() {
    let mut model = test_model();
    model.max_payload = 128;
    let sim = crate::search::Simulator::new(model);
    let big = "x".repeat(512);
    let trace = sim.run(&Interaction {
        id: 3,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 10, payload: Some(big) },
        ],
    });
    assert!(trace.findings.iter().any(|f| {
        f.anomalies.iter().any(|a| a.class == AnomalyClass::Resource && a.severity == Severity::Critical)
    }));
}

#[test]
fn guard_requires_auth_payload() {
    let model = test_model();
    let sim = crate::search::Simulator::new(model);
    let trace = sim.run(&Interaction {
        id: 7,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 12, payload: Some("nope".into()) },
        ],
    });
    assert!(trace.findings.iter().any(|f| {
        f.anomalies.iter().any(|a| a.class == AnomalyClass::Authz)
    }));
}

#[test]
fn mutation_drop_shortens_steps() {
    let seed = seed_interaction();
    let m = Mutation { op: MutationOp::Drop, target_step: 1, extra: None };
    let out = crate::search::apply_mutation(&seed, &m).expect("drop should succeed");
    assert_eq!(out.steps.len(), 2);
    assert_eq!(out.steps[1].ref_id, 12);
}

#[test]
fn mutation_inject_appends_step() {
    let seed = seed_interaction();
    let m = Mutation { op: MutationOp::Inject, target_step: 1, extra: Some("99".into()) };
    let out = crate::search::apply_mutation(&seed, &m).expect("inject should succeed");
    assert_eq!(out.steps.len(), 4);
    assert_eq!(out.steps[1].ref_id, 99);
}

#[test]
fn directed_search_counts() {
    let model = test_model();
    let mut space = BehaviorSpace::new(model);
    let seed = seed_interaction();
    let mutators = vec![
        Mutation { op: MutationOp::Drop, target_step: 1, extra: None },
        Mutation { op: MutationOp::Oversize, target_step: 0, extra: None },
        Mutation { op: MutationOp::Reorder, target_step: 0, extra: None },
    ];
    let report = crate::search::directed_search(&mut space, &seed, &mutators);
    assert_eq!(report.tested, 4);
    assert_eq!(report.total_candidates, 3);
}

#[test]
fn summary_counts_anomaly_classes() {
    let model = test_model();
    let mut space = BehaviorSpace::new(model.clone());
    let sim = crate::search::Simulator::new(model);
    let bad = Interaction {
        id: 5,
        steps: vec![
            Step { actor: Role::Client, kind: StepKind::Action, ref_id: 77, payload: None },
        ],
    };
    let trace = sim.run(&bad);
    space.register_trace(trace);
    let summary = space.summary();
    assert_eq!(summary.get(&AnomalyClass::ProtocolViolation), Some(&1));
}
