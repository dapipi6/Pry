use pry_core::model::{
    BehaviorSpace, Interaction, ProtocolModel, Role, Rule, State, Step, StepKind, Action,
};

#[test]
fn space_new_starts_empty() {
    let model = ProtocolModel {
        name: "tcp".into(),
        version: "1".into(),
        max_payload: 1024,
        states: vec![State { id: 0, label: "closed".into(), terminal: false }],
        actions: vec![Action { id: 1, label: "syn".into(), fields: vec![] }],
        rules: vec![Rule {
            from: 0,
            to: 0,
            trigger: 1,
            actor: Role::Client,
            guard: None,
        }],
    };
    let mut space = BehaviorSpace::new(model);
    space.add_interaction(Interaction {
        id: 1,
        steps: vec![Step {
            actor: Role::Client,
            kind: StepKind::Action,
            ref_id: 1,
            payload: None,
        }],
    });
    assert_eq!(space.interactions.len(), 1);
}
