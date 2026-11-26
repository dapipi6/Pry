use crate::feature_store::{FeatureStore, FeatureStatus};
use crate::reverse::{capture_unknown, UnknownFeature};

fn sample_unknowns() -> Vec<UnknownFeature> {
    use crate::reverse::UnknownKind;
    vec![
        UnknownFeature {
            kind: UnknownKind::HighEntropy,
            fingerprint: "ab12cd34".into(),
            detail: "entropy=7.2 bytes=512".into(),
            offset: 0,
        },
        UnknownFeature {
            kind: UnknownKind::UnmatchedImport,
            fingerprint: "ef56gh78".into(),
            detail: "NewApiXyz".into(),
            offset: 128,
        },
    ]
}

fn sig() -> crate::reverse::FeatureSignature {
    crate::reverse::FeatureSignature {
        format: "pe".into(),
        sha256_prefix: "deadbeef".into(),
        string_count: 10,
        import_hints: vec!["LoadLibrary".into()],
        entropy: 7.0,
        bytes: 512,
    }
}

#[test]
fn archive_novel_adds_and_dedups() {
    let mut store = FeatureStore::default();
    let unknowns = sample_unknowns();
    let added = store.archive_novel(&unknowns, &sig(), "test");
    assert_eq!(added.len(), 2);
    assert_eq!(store.features.len(), 2);
    assert_eq!(store.features[0].id, 1);
    assert_eq!(store.features[1].id, 2);
    assert_eq!(store.features[0].status, FeatureStatus::Archived);

    let added2 = store.archive_novel(&unknowns, &sig(), "test");
    assert_eq!(added2.len(), 0);
    assert_eq!(store.features.len(), 2);
}

#[test]
fn match_unknowns_separates_known_archived_novel() {
    let mut store = FeatureStore::default();
    let unknowns = sample_unknowns();
    let _ = store.archive_novel(&unknowns, &sig(), "src");
    store.promote(1);

    let third = UnknownFeature {
        kind: crate::reverse::UnknownKind::OddString,
        fingerprint: "new12345".into(),
        detail: "novel".into(),
        offset: 0,
    };
    let all = vec![unknowns[0].clone(), unknowns[1].clone(), third];
    let m = store.match_unknowns(&all);
    assert_eq!(m.known, vec![1]);
    assert_eq!(m.archived, vec![2]);
    assert_eq!(m.novel.len(), 1);
}

#[test]
fn store_round_trip_json() {
    let mut store = FeatureStore::default();
    let unknowns = sample_unknowns();
    let _ = store.archive_novel(&unknowns, &sig(), "roundtrip");
    let json = serde_json::to_string(&store).unwrap();
    let loaded: FeatureStore = serde_json::from_str(&json).unwrap();
    assert_eq!(loaded.features.len(), 2);
    assert_eq!(loaded.features[0].kind, unknowns[0].kind);
}

#[test]
fn load_missing_path_gives_empty() {
    let store = FeatureStore::load("/nonexistent/path/xyz.json");
    assert_eq!(store.features.len(), 0);
}

#[test]
fn capture_unknown_detects_high_entropy() {
    let data: Vec<u8> = (0..=255u8).flat_map(|i| vec![i, i]).collect();
    let strings = crate::reverse::extract_strings(&data, 4);
    let sig = crate::reverse::fingerprint(&data);
    let blocks = vec![];
    let unknowns = capture_unknown(&data, &strings, &sig, &blocks);
    assert!(unknowns.iter().any(|u| u.kind == crate::reverse::UnknownKind::HighEntropy));
}
