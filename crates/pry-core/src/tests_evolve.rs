
use crate::model::{BehaviorSpace, Role, StepKind};

fn evolve_model() -> crate::model::ProtocolModel {
    crate::model::ProtocolModel {
        name: "http2".into(),
        version: "0.9".into(),
        max_payload: 1024,
        states: vec![
            crate::model::State { id: 0, label: "idle".into(), terminal: false },
            crate::model::State { id: 1, label: "sending".into(), terminal: false },
            crate::model::State { id: 2, label: "receiving".into(), terminal: false },
            crate::model::State { id: 3, label: "closed".into(), terminal: true },
        ],
        actions: vec![
            crate::model::Action { id: 10, label: "send_head".into(), fields: vec!["method".into(), "path".into()] },
            crate::model::Action { id: 11, label: "recv_res".into(), fields: vec!["status".into()] },
            crate::model::Action { id: 12, label: "close".into(), fields: vec![] },
        ],
        rules: vec![
            crate::model::Rule { from: 0, to: 1, trigger: 10, actor: Role::Client, guard: None },
            crate::model::Rule { from: 1, to: 2, trigger: 11, actor: Role::Server, guard: None },
            crate::model::Rule { from: 2, to: 3, trigger: 12, actor: Role::Client, guard: None },
        ],
    }
}

#[test]
fn evolve_produces_candidates_and_fitness() {
    let model = evolve_model();
    let mut space = BehaviorSpace::new(model.clone());
    let seed = crate::model::Interaction {
        id: 1,
        steps: vec![
            crate::model::Step {
                actor: Role::Client,
                kind: StepKind::Action,
                ref_id: 10,
                payload: Some("GET /".into()),
            },
            crate::model::Step {
                actor: Role::Server,
                kind: StepKind::Action,
                ref_id: 11,
                payload: None,
            },
        ],
    };
    let rep = crate::search::evolve(&mut space, &seed, 4, 8);
    assert_eq!(rep.generations, 4);
    assert_eq!(rep.population, 8);
    assert!(!rep.best.is_empty());
    let mut sorted = rep.best.clone();
    sorted.sort_by(|a, b| b.fitness.cmp(&a.fitness));
    for c in sorted.windows(2) {
        assert!(c[0].fitness >= c[1].fitness);
    }
}

#[test]
fn preset_parse_and_tuning() {
    assert_eq!(crate::search::Preset::parse("quick"), Some(crate::search::Preset::Quick));
    assert_eq!(crate::search::Preset::parse("deep"), Some(crate::search::Preset::Deep));
    assert_eq!(crate::search::Preset::parse("evasion"), Some(crate::search::Preset::Evasion));
    assert_eq!(crate::search::Preset::parse("nope"), None);

    let quick = crate::search::Preset::Quick;
    assert_eq!(quick.generations(), 0);
    assert_eq!(quick.population(), 8);
    assert_eq!(quick.isolation().memory_cap_mb, 256);

    let deep = crate::search::Preset::Deep;
    assert!(deep.generations() > quick.generations());
    assert!(deep.population() > quick.population());
    assert!(!deep.deception().device_fingerprint.is_empty());

    let evasion = crate::search::Preset::Evasion;
    assert!(evasion.deception().hide_virt_bits);
}

#[test]
fn preset_drives_evolution_run() {
    let model = evolve_model();
    let mut space = BehaviorSpace::new(model.clone());
    let seed = crate::model::Interaction {
        id: 1,
        steps: vec![crate::model::Step {
            actor: Role::Client,
            kind: StepKind::Action,
            ref_id: 10,
            payload: Some("GET /".into()),
        }],
    };
    let preset = crate::search::Preset::Standard;
    let rep = crate::search::evolve(&mut space, &seed, preset.generations(), preset.population());
    assert_eq!(rep.generations, preset.generations());
}
