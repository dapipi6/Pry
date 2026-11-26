use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttckTechnique {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub apis: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttckPack {
    pub pack: String,
    pub version: String,
    pub source: String,
    pub techniques: Vec<AttckTechnique>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2Pattern {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub r#type: String,
    pub description: String,
    pub threshold: f64,
    pub unit: String,
    pub mitre_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2Pack {
    pub pack: String,
    pub version: String,
    pub source: String,
    pub patterns: Vec<C2Pattern>,
}

#[derive(Debug, Clone, Default)]
pub struct RuleLibrary {
    attck: Option<AttckPack>,
    c2: Option<C2Pack>,
    api_map: HashMap<String, Vec<String>>,
}

impl RuleLibrary {
    pub fn new() -> Self {
        Self {
            attck: None,
            c2: None,
            api_map: HashMap::new(),
        }
    }

    pub fn load_directory(&mut self, dir: &str) -> Result<usize, String> {
        let path = Path::new(dir);
        if !path.is_dir() {
            return Err(format!("rules directory not found: {dir}"));
        }
        let mut count = 0;
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                continue;
            }
            let data = fs::read(entry.path()).map_err(|e| e.to_string())?;
            if name.contains("attck") {
                let pack: AttckPack = serde_json::from_slice(&data)
                    .map_err(|e| format!("parse {name}: {e}"))?;
                for t in &pack.techniques {
                    for api in &t.apis {
                        self.api_map
                            .entry(api.clone())
                            .or_default()
                            .push(t.id.clone());
                    }
                }
                self.attck = Some(pack);
            } else if name.contains("c2") {
                let pack: C2Pack = serde_json::from_slice(&data)
                    .map_err(|e| format!("parse {name}: {e}"))?;
                self.c2 = Some(pack);
            }
            count += 1;
        }
        Ok(count)
    }

    pub fn attck(&self) -> Option<&AttckPack> {
        self.attck.as_ref()
    }

    pub fn c2(&self) -> Option<&C2Pack> {
        self.c2.as_ref()
    }

    pub fn technique_by_api(&self, api: &str) -> Vec<&str> {
        if let Some(v) = self.api_map.get(api) {
            return v.iter().map(|s| s.as_str()).collect();
        }
        self.attck
            .as_ref()
            .map(|pack| {
                pack.techniques
                    .iter()
                    .filter(|t| t.apis.iter().any(|a| a == api))
                    .map(|t| t.id.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn technique_by_id(&self, id: &str) -> Option<&AttckTechnique> {
        self.attck.as_ref()?.techniques.iter().find(|t| t.id == id)
    }

    pub fn map_imports(&self, imports: &[&str]) -> Vec<(String, String)> {
        imports
            .iter()
            .filter_map(|api| {
                let techs = self.technique_by_api(api);
                if techs.is_empty() {
                    None
                } else {
                    Some((api.to_string(), techs.join(",")))
                }
            })
            .collect()
    }

    pub fn c2_patterns(&self) -> Vec<&C2Pattern> {
        self.c2.as_ref().map(|p| p.patterns.iter().collect()).unwrap_or_default()
    }

    pub fn pattern_by_mitre(&self, technique_id: &str) -> Vec<&C2Pattern> {
        self.c2
            .as_ref()
            .map(|p| {
                p.patterns
                    .iter()
                    .filter(|pat| pat.mitre_refs.iter().any(|r| r.starts_with(technique_id)))
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_map_populated_from_attck() {
        let mut lib = RuleLibrary::new();
        lib.attck = Some(AttckPack {
            pack: "test".into(),
            version: "1".into(),
            source: "test".into(),
            techniques: vec![AttckTechnique {
                id: "T1055".into(),
                name: "Process Injection".into(),
                tactic: "defense-evasion".into(),
                apis: vec!["CreateRemoteThread".into(), "VirtualAllocEx".into()],
                description: "test".into(),
            }],
        });
        for api in &["CreateRemoteThread", "VirtualAllocEx"] {
            let mapped = lib.technique_by_api(api);
            assert_eq!(mapped, vec!["T1055"]);
        }
        assert!(lib.technique_by_api("UnknownAPI").is_empty());
    }

    #[test]
    fn map_imports_returns_only_matched() {
        let mut lib = RuleLibrary::new();
        lib.attck = Some(AttckPack {
            pack: "test".into(),
            version: "1".into(),
            source: "test".into(),
            techniques: vec![AttckTechnique {
                id: "T1055".into(),
                name: "Process Injection".into(),
                tactic: "defense-evasion".into(),
                apis: vec!["CreateRemoteThread".into()],
                description: "test".into(),
            }],
        });
        let result = lib.map_imports(&["CreateRemoteThread", "Foo"]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "CreateRemoteThread");
        assert_eq!(result[0].1, "T1055");
    }

    #[test]
    fn c2_pattern_mitre_filter() {
        let mut lib = RuleLibrary::new();
        lib.c2 = Some(C2Pack {
            pack: "test".into(),
            version: "1".into(),
            source: "test".into(),
            patterns: vec![
                C2Pattern {
                    id: "dns_tunnel_high_entropy".into(),
                    name: "DNS Tunneling".into(),
                    severity: "high".into(),
                    r#type: "dns".into(),
                    description: "test".into(),
                    threshold: 4.5,
                    unit: "bits_per_char".into(),
                    mitre_refs: vec!["T1071.004".into()],
                },
                C2Pattern {
                    id: "lsass_access".into(),
                    name: "LSASS Access".into(),
                    severity: "critical".into(),
                    r#type: "process".into(),
                    description: "test".into(),
                    threshold: 0.0,
                    unit: "lsass_read_attempt".into(),
                    mitre_refs: vec!["T1003.001".into()],
                },
            ],
        });
        let hits = lib.pattern_by_mitre("T1071");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "dns_tunnel_high_entropy");
        let none = lib.pattern_by_mitre("T9999");
        assert!(none.is_empty());
    }
}
