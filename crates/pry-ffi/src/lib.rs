use std::ffi::{c_char, c_int, CStr, CString};
use std::os::raw::c_void;

use pry_core::model::{BehaviorSpace, ProtocolModel};

#[no_mangle]
pub extern "C" fn pry_rust_model_new(
    name: *const c_char,
    version: *const c_char,
    states_json: *const c_char,
    actions_json: *const c_char,
    rules_json: *const c_char,
    max_payload: u32,
) -> *mut c_void {
    let model = match parse_model(
        name,
        version,
        states_json,
        actions_json,
        rules_json,
        max_payload,
    ) {
        Some(m) => m,
        None => return std::ptr::null_mut(),
    };
    Box::into_raw(Box::new(model)) as *mut c_void
}

#[no_mangle]
pub extern "C" fn pry_rust_model_free(p: *mut c_void) {
    if !p.is_null() {
        unsafe {
            let _ = Box::from_raw(p as *mut ProtocolModel);
        }
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_run_scan(
    model_ptr: *const c_void,
    interactions_json: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if model_ptr.is_null() || interactions_json.is_null() || out.is_null() {
        return -1;
    }
    let model = unsafe { &*(model_ptr as *const ProtocolModel) };
    let interactions: Vec<pry_core::model::Interaction> = match unsafe {
        CStr::from_ptr(interactions_json)
    }
    .to_str()
    .ok()
    .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => return -2,
    };

    let mut space = BehaviorSpace::new(model.clone());
    let sim = pry_core::search::Simulator::new(model.clone());
    let mut traces = Vec::new();
    for i in &interactions {
        space.add_interaction(i.clone());
        let t = sim.run(i);
        space.register_trace(t.clone());
        if !t.findings.is_empty() {
            traces.push(t);
        }
    }

    let report = pry_core::search::SearchReport {
        total_candidates: interactions.len(),
        tested: interactions.len(),
        triggered: traces,
    };

    let json = pry_core::report::report_json(&report).to_string();
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -3,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_free_string(p: *mut c_char) {
    if p.is_null() {
        return;
    }
    unsafe {
        let _ = CString::from_raw(p);
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_evolve(
    model_ptr: *const c_void,
    seed_json: *const c_char,
    preset_name: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if model_ptr.is_null() || seed_json.is_null() || preset_name.is_null() || out.is_null() {
        return -1;
    }
    let preset: Option<pry_core::search::Preset> =
        unsafe { CStr::from_ptr(preset_name).to_str() }.ok().and_then(|s| pry_core::search::Preset::parse(s));
    let preset = match preset {
        Some(p) => p,
        None => return -4,
    };
    let model = unsafe { &*(model_ptr as *const ProtocolModel) };
    let seed: pry_core::model::Interaction = match unsafe {
        CStr::from_ptr(seed_json)
    }
    .to_str()
    .ok()
    .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => return -2,
    };
    let mut space = BehaviorSpace::new(model.clone());
    let report = pry_core::search::evolve(&mut space, &seed, preset.generations(), preset.population());
    let json = serde_json::to_string(&report).unwrap_or_default();
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -3,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_reverse(
    bin_json: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if bin_json.is_null() || out.is_null() {
        return -1;
    }
    let payload = match unsafe { CStr::from_ptr(bin_json) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let bytes = match hex_decode(payload) {
        Some(b) => b,
        None => return -3,
    };
    let report = pry_core::reverse::analyze(&bytes, None, None);
    let json = match serde_json::to_string(&report) {
        Ok(s) => s,
        Err(_) => return -4,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -5,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_load(path: *const c_char) -> *mut c_void {
    let path = match unsafe { CStr::from_ptr(path) }.to_str().ok() {
        Some(v) => v,
        None => return std::ptr::null_mut(),
    };
    let store = pry_core::feature_store::FeatureStore::load(path);
    Box::into_raw(Box::new(store)) as *mut c_void
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(p as *mut pry_core::feature_store::FeatureStore);
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_archive(
    store_ptr: *mut c_void,
    report_json: *const c_char,
    source: *const c_char,
    save_path: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if store_ptr.is_null() || report_json.is_null() || source.is_null() || out.is_null() {
        return -1;
    }
    let report: pry_core::reverse::ReverseReport = match unsafe {
        CStr::from_ptr(report_json)
    }
    .to_str()
    .ok()
    .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => return -2,
    };
    let source = unsafe { CStr::from_ptr(source) }.to_string_lossy().into_owned();
    let save_path = match unsafe { CStr::from_ptr(save_path) }.to_str().ok() {
        Some(v) => v,
        None => return -3,
    };
    let store = unsafe { &mut *(store_ptr as *mut pry_core::feature_store::FeatureStore) };
    let added = store.archive_novel(&report.unknown_features, &report.signature, &source);
    if let Err(_) = store.save(save_path) {
        return -4;
    }
    let json = match serde_json::to_string(&added) {
        Ok(s) => s,
        Err(_) => return -5,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -6,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_match(
    store_ptr: *const c_void,
    report_json: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if store_ptr.is_null() || report_json.is_null() || out.is_null() {
        return -1;
    }
    let report: pry_core::reverse::ReverseReport = match unsafe {
        CStr::from_ptr(report_json)
    }
    .to_str()
    .ok()
    .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => return -2,
    };
    let store = unsafe { &*(store_ptr as *const pry_core::feature_store::FeatureStore) };
    let match_result = store.match_unknowns(&report.unknown_features);
    let json = match serde_json::to_string(&match_result) {
        Ok(s) => s,
        Err(_) => return -3,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -4,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_promote(store_ptr: *mut c_void, id: u32) -> c_int {
    if store_ptr.is_null() {
        return -1;
    }
    let store = unsafe { &mut *(store_ptr as *mut pry_core::feature_store::FeatureStore) };
    if store.promote(id) {
        0
    } else {
        -2
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_save(
    store_ptr: *mut c_void,
    save_path: *const c_char,
) -> c_int {
    if store_ptr.is_null() || save_path.is_null() {
        return -1;
    }
    let path = match unsafe { CStr::from_ptr(save_path) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    if path.is_empty() {
        return -3;
    }
    let store = unsafe { &*(store_ptr as *const pry_core::feature_store::FeatureStore) };
    if store.save(path).is_ok() {
        0
    } else {
        -4
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_feature_store_json(
    store_ptr: *const c_void,
    out: *mut *mut c_char,
) -> c_int {
    if store_ptr.is_null() || out.is_null() {
        return -1;
    }
    let store = unsafe { &*(store_ptr as *const pry_core::feature_store::FeatureStore) };
    let json = match serde_json::to_string(store) {
        Ok(s) => s,
        Err(_) => return -2,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -3,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_load_rules_dir(
    dir: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if dir.is_null() || out.is_null() {
        return -1;
    }
    let dir = match unsafe { CStr::from_ptr(dir) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let mut lib = pry_core::rule_lib::RuleLibrary::new();
    match lib.load_directory(dir) {
        Ok(n) => {
            let json = serde_json::to_string(&n).unwrap_or_default();
            match CString::new(json) {
                Ok(cs) => unsafe {
                    *out = cs.into_raw();
                },
                Err(_) => return -3,
            }
        }
        Err(_) => return -4,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_rule_attck_map(
    dir: *const c_char,
    imports_json: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if dir.is_null() || imports_json.is_null() || out.is_null() {
        return -1;
    }
    let dir = match unsafe { CStr::from_ptr(dir) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let raw: Vec<String> = match unsafe { CStr::from_ptr(imports_json) }
        .to_str()
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
    {
        Some(v) => v,
        None => return -3,
    };
    let refs: Vec<&str> = raw.iter().map(|s| s.as_str()).collect();
    let mut lib = pry_core::rule_lib::RuleLibrary::new();
    if lib.load_directory(dir).is_err() {
        return -4;
    }
    let mapped = lib.map_imports(&refs);
    let objects: Vec<serde_json::Value> = mapped
        .iter()
        .map(|(api, techs)| {
            serde_json::json!({ "api": api, "techniques": techs })
        })
        .collect();
    let json = match serde_json::to_string(&objects) {
        Ok(s) => s,
        Err(_) => return -5,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -6,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_rule_c2_patterns(
    dir: *const c_char,
    mitre_id: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if dir.is_null() || out.is_null() {
        return -1;
    }
    let dir = match unsafe { CStr::from_ptr(dir) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let mut lib = pry_core::rule_lib::RuleLibrary::new();
    if lib.load_directory(dir).is_err() {
        return -3;
    }
    let mitre = if mitre_id.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(mitre_id).to_string_lossy().into_owned() }
    };
    let patterns: Vec<serde_json::Value> = if mitre.is_empty() {
        lib.c2_patterns()
            .into_iter()
            .map(|p| serde_json::to_value(p).unwrap_or_default())
            .collect()
    } else {
        lib.pattern_by_mitre(&mitre)
            .into_iter()
            .map(|p| serde_json::to_value(p).unwrap_or_default())
            .collect()
    };
    let json = match serde_json::to_string(&patterns) {
        Ok(s) => s,
        Err(_) => return -4,
    };
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -5,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_load_model_dir(
    dir: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if dir.is_null() || out.is_null() {
        return -1;
    }
    let dir = match unsafe { CStr::from_ptr(dir) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let mut lib = pry_core::model_lib::ModelLibrary::new();
    match lib.load_directory(dir) {
        Ok(_) => {}
        Err(_) => return -3,
    }
    let names = lib.names();
    let json = serde_json::to_string(&names).unwrap_or_default();
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -4,
    }
    0
}

#[no_mangle]
pub extern "C" fn pry_rust_model_by_name(
    dir: *const c_char,
    name: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if dir.is_null() || name.is_null() || out.is_null() {
        return -1;
    }
    let dir = match unsafe { CStr::from_ptr(dir) }.to_str().ok() {
        Some(v) => v,
        None => return -2,
    };
    let name = match unsafe { CStr::from_ptr(name) }.to_str().ok() {
        Some(v) => v,
        None => return -3,
    };
    let mut lib = pry_core::model_lib::ModelLibrary::new();
    if lib.load_directory(dir).is_err() {
        return -4;
    }
    match lib.get(name) {
        Some(m) => {
            let json = serde_json::to_string(m).unwrap_or_default();
            match CString::new(json) {
                Ok(cs) => unsafe {
                    *out = cs.into_raw();
                },
                Err(_) => return -5,
            }
            0
        }
        None => -6,
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

#[no_mangle]
pub extern "C" fn pry_rust_sandbox_new(
    name: *const c_char,
    version: *const c_char,
    states_json: *const c_char,
    actions_json: *const c_char,
    rules_json: *const c_char,
    max_payload: u32,
    isolation_json: *const c_char,
    deception_json: *const c_char,
) -> *mut c_void {
    unsafe {
        let model = match parse_model(
            name,
            version,
            states_json,
            actions_json,
            rules_json,
            max_payload,
        ) {
            Some(m) => m,
            None => return std::ptr::null_mut(),
        };
        let isolation: pry_core::sandbox::IsolationPolicy = match CStr::from_ptr(isolation_json)
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str(s).ok())
        {
            Some(v) => v,
            None => return std::ptr::null_mut(),
        };
        let deception: pry_core::sandbox::DeceptionProfile = match CStr::from_ptr(deception_json)
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str(s).ok())
        {
            Some(v) => v,
            None => return std::ptr::null_mut(),
        };
        let session = pry_core::sandbox::SandboxSession::new(model, deception, isolation);
        Box::into_raw(Box::new(session)) as *mut c_void
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_sandbox_free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(p as *mut pry_core::sandbox::SandboxSession);
    }
}

#[no_mangle]
pub extern "C" fn pry_rust_sandbox_run(
    session_ptr: *const c_void,
    samples_json: *const c_char,
    out: *mut *mut c_char,
) -> c_int {
    if session_ptr.is_null() || samples_json.is_null() || out.is_null() {
        return -1;
    }
    let session = unsafe { &*(session_ptr as *const pry_core::sandbox::SandboxSession) };
    let samples: Vec<pry_core::sandbox::BehaviorRecord> = match unsafe {
        CStr::from_ptr(samples_json)
    }
    .to_str()
    .ok()
    .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => return -2,
    };
    let report = session.run(samples);
    let json = pry_core::report::sandbox_report_json(&report).to_string();
    match CString::new(json) {
        Ok(cs) => unsafe {
            *out = cs.into_raw();
        },
        Err(_) => return -3,
    }
    0
}

#[cfg(test)]
mod ffi_sandbox_test {
    use super::*;

    #[test]
    fn sandbox_new_returns_ptr() {
        let name = CString::new("win").unwrap();
        let version = CString::new("1").unwrap();
        let states = CString::new(r#"[{"id":0,"label":"idle","terminal":false}]"#).unwrap();
        let actions = CString::new(r#"[{"id":10,"label":"exec","fields":["cmd"]}]"#).unwrap();
        let rules = CString::new(r#"[{"from":0,"to":1,"trigger":10,"actor":"client"}]"#).unwrap();
        let iso = CString::new(r#"{"flags":["no_network"],"memory_cap_mb":512}"#).unwrap();
        let dec = CString::new(r#"{"frozen_clock":1,"mac":"aa","hide_virt_bits":true}"#).unwrap();

        let ptr = pry_rust_sandbox_new(
            name.as_ptr(),
            version.as_ptr(),
            states.as_ptr(),
            actions.as_ptr(),
            rules.as_ptr(),
            1024,
            iso.as_ptr(),
            dec.as_ptr(),
        );
        assert!(!ptr.is_null(), "sandbox_new returned null");
    }
}

fn parse_model(
    name: *const c_char,
    version: *const c_char,
    states_json: *const c_char,
    actions_json: *const c_char,
    rules_json: *const c_char,
    max_payload: u32,
) -> Option<pry_core::model::ProtocolModel> {
    unsafe {
        let name = CStr::from_ptr(name).to_string_lossy().into_owned();
        let version = CStr::from_ptr(version).to_string_lossy().into_owned();
        let states: Vec<pry_core::model::State> = CStr::from_ptr(states_json)
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str(s).ok())?;
        let actions: Vec<pry_core::model::Action> = CStr::from_ptr(actions_json)
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str(s).ok())?;
        let rules: Vec<pry_core::model::Rule> = CStr::from_ptr(rules_json)
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str(s).ok())?;
        Some(pry_core::model::ProtocolModel {
            name,
            version,
            states,
            actions,
            rules,
            max_payload: max_payload as usize,
        })
    }
}
