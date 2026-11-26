use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::reverse::{FeatureSignature, UnknownFeature, UnknownKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureStatus {
    Archived,
    Known,
}

impl FeatureStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FeatureStatus::Archived => "archived",
            FeatureStatus::Known => "known",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFeature {
    pub id: u32,
    pub kind: UnknownKind,
    pub fingerprint: String,
    pub detail: String,
    pub status: FeatureStatus,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FeatureStore {
    pub features: Vec<StoredFeature>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FeatureMatch {
    pub known: Vec<u32>,
    pub archived: Vec<u32>,
    pub novel: Vec<u32>,
}

impl FeatureStore {
    pub fn load(path: &str) -> Self {
        if path.is_empty() {
            return FeatureStore::default();
        }
        match fs::read_to_string(Path::new(path)) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => FeatureStore::default(),
        }
    }

    pub fn save(&self, path: &str) -> Result<(), std::io::Error> {
        if path.is_empty() {
            return Ok(());
        }
        let text = serde_json::to_string_pretty(self).unwrap_or_default();
        fs::write(Path::new(path), text)
    }

    fn next_id(&self) -> u32 {
        self.features.iter().map(|f| f.id).max().unwrap_or(0) + 1
    }

    pub fn archive_novel(
        &mut self,
        unknowns: &[UnknownFeature],
        signature: &FeatureSignature,
        source: &str,
    ) -> Vec<StoredFeature> {
        let seen: std::collections::HashSet<String> = self
            .features
            .iter()
            .map(|f| f.fingerprint.clone())
            .collect();
        let mut added = Vec::new();
        let mut next = self.next_id();
        for uf in unknowns {
            if seen.contains(&uf.fingerprint) {
                continue;
            }
            let entry = StoredFeature {
                id: next,
                kind: uf.kind,
                fingerprint: uf.fingerprint.clone(),
                detail: format!(
                    "{} | {} | src={}",
                    uf.detail, signature.sha256_prefix, source
                ),
                status: FeatureStatus::Archived,
                source: source.to_string(),
            };
            next += 1;
            self.features.push(entry.clone());
            added.push(entry);
        }
        added
    }

    pub fn promote(&mut self, id: u32) -> bool {
        if let Some(f) = self.features.iter_mut().find(|f| f.id == id) {
            f.status = FeatureStatus::Known;
            true
        } else {
            false
        }
    }

    pub fn match_unknowns(&self, unknowns: &[UnknownFeature]) -> FeatureMatch {
        let mut out = FeatureMatch::default();
        for uf in unknowns {
            match self.features.iter().find(|f| f.fingerprint == uf.fingerprint) {
                Some(f) => match f.status {
                    FeatureStatus::Known => out.known.push(f.id),
                    FeatureStatus::Archived => out.archived.push(f.id),
                },
                None => out.novel.push(self.next_id()),
            }
        }
        out
    }

    pub fn by_kind(&self, kind: UnknownKind) -> Vec<&StoredFeature> {
        self.features.iter().filter(|f| f.kind == kind).collect()
    }
}
