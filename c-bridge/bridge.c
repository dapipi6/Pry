#include "bridge.h"

void *pry_rust_model_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload);

void pry_rust_model_free(void *model);

int pry_rust_run_scan(
    void *model,
    const char *interactions_json,
    char **out);

void pry_rust_free_string(char *s);

void *pry_rust_sandbox_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload,
    const char *isolation_json,
    const char *deception_json);

void pry_rust_sandbox_free(void *session);

int pry_rust_sandbox_run(
    void *session,
    const char *samples_json,
    char **out);

int pry_rust_evolve(
    void *model,
    const char *seed_json,
    const char *preset_name,
    char **out);

int pry_rust_reverse(const char *bin_hex, char **out);

void *pry_rust_feature_load(const char *path);

void pry_rust_feature_free(void *store);

int pry_rust_feature_archive(
    void *store,
    const char *report_json,
    const char *source,
    const char *save_path,
    char **out);

int pry_rust_feature_match(
    void *store,
    const char *report_json,
    char **out);

int pry_rust_feature_promote(void *store, uint32_t id);

int pry_rust_feature_save(void *store, const char *save_path);

int pry_rust_feature_store_json(void *store, char **out);

int pry_rust_load_model_dir(const char *dir, char **out);

int pry_rust_model_by_name(const char *dir, const char *name, char **out);

int pry_rust_load_rules_dir(const char *dir, char **out);

int pry_rust_rule_attck_map(const char *dir, const char *imports_json, char **out);

int pry_rust_rule_c2_patterns(const char *dir, const char *mitre_id, char **out);

PRY_EXPORT void *pry_bridge_model_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload) {
    return pry_rust_model_new(name, version, states_json, actions_json, rules_json, max_payload);
}

PRY_EXPORT void pry_bridge_model_free(void *model) {
    pry_rust_model_free(model);
}

PRY_EXPORT pry_result_t pry_bridge_run_scan(void *model, const char *interactions_json) {
    char *out = NULL;
    int rc = pry_rust_run_scan(model, interactions_json, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT void pry_bridge_free_string(char *s) {
    pry_rust_free_string(s);
}

PRY_EXPORT void *pry_bridge_sandbox_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload,
    const char *isolation_json,
    const char *deception_json) {
    return pry_rust_sandbox_new(
        name, version, states_json, actions_json, rules_json, max_payload,
        isolation_json, deception_json);
}

PRY_EXPORT void pry_bridge_sandbox_free(void *session) {
    pry_rust_sandbox_free(session);
}

PRY_EXPORT pry_result_t pry_bridge_sandbox_run(void *session, const char *samples_json) {
    char *out = NULL;
    int rc = pry_rust_sandbox_run(session, samples_json, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_evolve(void *model, const char *seed_json, const char *preset_name) {
    char *out = NULL;
    int rc = pry_rust_evolve(model, seed_json, preset_name, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_reverse(const char *bin_hex) {
    char *out = NULL;
    int rc = pry_rust_reverse(bin_hex, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT void *pry_bridge_feature_load(const char *path) {
    return pry_rust_feature_load(path);
}

PRY_EXPORT void pry_bridge_feature_free(void *store) {
    pry_rust_feature_free(store);
}

PRY_EXPORT pry_result_t pry_bridge_feature_archive(
    void *store,
    const char *report_json,
    const char *source,
    const char *save_path) {
    char *out = NULL;
    int rc = pry_rust_feature_archive(store, report_json, source, save_path, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_feature_match(void *store, const char *report_json) {
    char *out = NULL;
    int rc = pry_rust_feature_match(store, report_json, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT int pry_bridge_feature_save(void *store, const char *save_path) {
    return pry_rust_feature_save(store, save_path);
}

PRY_EXPORT pry_result_t pry_bridge_feature_store_json(void *store) {
    char *out = NULL;
    int rc = pry_rust_feature_store_json(store, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT int pry_bridge_feature_promote(void *store, uint32_t id) {
    return pry_rust_feature_promote(store, id);
}

PRY_EXPORT pry_result_t pry_bridge_load_model_dir(const char *dir) {
    char *out = NULL;
    int rc = pry_rust_load_model_dir(dir, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_model_by_name(const char *dir, const char *name) {
    char *out = NULL;
    int rc = pry_rust_model_by_name(dir, name, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_load_rules_dir(const char *dir) {
    char *out = NULL;
    int rc = pry_rust_load_rules_dir(dir, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_rule_attck_map(const char *dir, const char *imports_json) {
    char *out = NULL;
    int rc = pry_rust_rule_attck_map(dir, imports_json, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT pry_result_t pry_bridge_rule_c2_patterns(const char *dir, const char *mitre_id) {
    char *out = NULL;
    int rc = pry_rust_rule_c2_patterns(dir, mitre_id, &out);
    pry_result_t r;
    r.rc = rc;
    r.payload = out;
    return r;
}

PRY_EXPORT int pry_bridge_run_scan_ex(void *model, const char *interactions_json, char **out) {
    return pry_rust_run_scan(model, interactions_json, out);
}

PRY_EXPORT int pry_bridge_sandbox_run_ex(void *session, const char *samples_json, char **out) {
    return pry_rust_sandbox_run(session, samples_json, out);
}

PRY_EXPORT int pry_bridge_evolve_ex(void *model, const char *seed_json, const char *preset_name, char **out) {
    return pry_rust_evolve(model, seed_json, preset_name, out);
}

PRY_EXPORT int pry_bridge_reverse_ex(const char *bin_hex, char **out) {
    return pry_rust_reverse(bin_hex, out);
}

PRY_EXPORT int pry_bridge_feature_archive_ex(
    void *store,
    const char *report_json,
    const char *source,
    const char *save_path,
    char **out) {
    return pry_rust_feature_archive(store, report_json, source, save_path, out);
}

PRY_EXPORT int pry_bridge_feature_match_ex(void *store, const char *report_json, char **out) {
    return pry_rust_feature_match(store, report_json, out);
}

PRY_EXPORT int pry_bridge_feature_store_json_ex(void *store, char **out) {
    return pry_rust_feature_store_json(store, out);
}

PRY_EXPORT int pry_bridge_load_model_dir_ex(const char *dir, char **out) {
    return pry_rust_load_model_dir(dir, out);
}

PRY_EXPORT int pry_bridge_model_by_name_ex(const char *dir, const char *name, char **out) {
    return pry_rust_model_by_name(dir, name, out);
}

PRY_EXPORT int pry_bridge_load_rules_dir_ex(const char *dir, char **out) {
    return pry_rust_load_rules_dir(dir, out);
}

PRY_EXPORT int pry_bridge_rule_attck_map_ex(const char *dir, const char *imports_json, char **out) {
    return pry_rust_rule_attck_map(dir, imports_json, out);
}

PRY_EXPORT int pry_bridge_rule_c2_patterns_ex(const char *dir, const char *mitre_id, char **out) {
    return pry_rust_rule_c2_patterns(dir, mitre_id, out);
}
