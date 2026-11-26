use crate::model::ProtocolModel;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelLibrary {
    models: HashMap<String, ProtocolModel>,
}

impl ModelLibrary {
    pub fn new() -> Self {
        Self {
            models: HashMap::new(),
        }
    }

    pub fn load_directory(&mut self, dir: &str) -> Result<usize, String> {
        let path = Path::new(dir);
        if !path.is_dir() {
            return Err(format!("model directory not found: {dir}"));
        }
        let mut count = 0;
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") {
                let data = fs::read(entry.path()).map_err(|e| e.to_string())?;
                let model: ProtocolModel = serde_json::from_slice(&data)
                    .map_err(|e| format!("parse {name}: {e}"))?;
                let key = name.strip_suffix(".json").unwrap_or(&name).to_string();
                self.models.insert(key, model);
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn get(&self, name: &str) -> Option<&ProtocolModel> {
        self.models.get(name)
    }

    pub fn names(&self) -> Vec<&String> {
        let mut v: Vec<&String> = self.models.keys().collect();
        v.sort();
        v
    }

    pub fn len(&self) -> usize {
        self.models.len()
    }

    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_model() -> ProtocolModel {
        ProtocolModel {
            name: "test".into(),
            version: "1".into(),
            max_payload: 1024,
            states: vec![crate::model::State {
                id: 0,
                label: "s0".into(),
                terminal: false,
            }],
            actions: vec![crate::model::Action {
                id: 1,
                label: "act".into(),
                fields: vec![],
            }],
            rules: vec![crate::model::Rule {
                from: 0,
                to: 0,
                trigger: 1,
                actor: crate::model::Role::Client,
                guard: None,
            }],
        }
    }

    #[test]
    fn library_round_trip() {
        let mut lib = ModelLibrary::new();
        let json = serde_json::to_string_pretty(&sample_model()).unwrap();
        let dir = std::env::temp_dir().join("pry_model_test");
        let _ = fs::create_dir_all(&dir);
        fs::write(dir.join("test.json"), json).unwrap();
        let n = lib.load_directory(dir.to_str().unwrap()).unwrap();
        assert_eq!(n, 1);
        assert!(lib.get("test").is_some());
        assert_eq!(lib.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_missing_dir() {
        let mut lib = ModelLibrary::new();
        let err = lib.load_directory("/nonexistent/models_xyz").unwrap_err();
        assert!(err.contains("not found"));
    }
}
