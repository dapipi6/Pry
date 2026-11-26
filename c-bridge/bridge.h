#ifndef PRY_BRIDGE_H
#define PRY_BRIDGE_H

#include <stdint.h>
#include <stddef.h>

#ifdef _MSC_VER
#define PRY_EXPORT __declspec(dllexport)
#else
#define PRY_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int rc;
    char *payload;
} pry_result_t;

PRY_EXPORT void *pry_bridge_model_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload);

PRY_EXPORT void pry_bridge_model_free(void *model);

PRY_EXPORT pry_result_t pry_bridge_run_scan(
    void *model,
    const char *interactions_json);

PRY_EXPORT void pry_bridge_free_string(char *s);

PRY_EXPORT void *pry_bridge_sandbox_new(
    const char *name,
    const char *version,
    const char *states_json,
    const char *actions_json,
    const char *rules_json,
    uint32_t max_payload,
    const char *isolation_json,
    const char *deception_json);

PRY_EXPORT void pry_bridge_sandbox_free(void *session);

PRY_EXPORT pry_result_t pry_bridge_sandbox_run(void *session, const char *samples_json);

PRY_EXPORT pry_result_t pry_bridge_evolve(
    void *model,
    const char *seed_json,
    const char *preset_name);

PRY_EXPORT pry_result_t pry_bridge_reverse(const char *bin_hex);

PRY_EXPORT void *pry_bridge_feature_load(const char *path);

PRY_EXPORT void pry_bridge_feature_free(void *store);

PRY_EXPORT pry_result_t pry_bridge_feature_archive(
    void *store,
    const char *report_json,
    const char *source,
    const char *save_path);

PRY_EXPORT pry_result_t pry_bridge_feature_match(
    void *store,
    const char *report_json);

PRY_EXPORT pry_result_t pry_bridge_feature_store_json(void *store);

PRY_EXPORT int pry_bridge_feature_promote(void *store, uint32_t id);

PRY_EXPORT int pry_bridge_feature_save(void *store, const char *save_path);

PRY_EXPORT pry_result_t pry_bridge_load_model_dir(const char *dir);

PRY_EXPORT pry_result_t pry_bridge_model_by_name(const char *dir, const char *name);

PRY_EXPORT pry_result_t pry_bridge_load_rules_dir(const char *dir);

PRY_EXPORT pry_result_t pry_bridge_rule_attck_map(const char *dir, const char *imports_json);

PRY_EXPORT pry_result_t pry_bridge_rule_c2_patterns(const char *dir, const char *mitre_id);

PRY_EXPORT int pry_bridge_run_scan_ex(void *model, const char *interactions_json, char **out);

PRY_EXPORT int pry_bridge_sandbox_run_ex(void *session, const char *samples_json, char **out);

PRY_EXPORT int pry_bridge_evolve_ex(void *model, const char *seed_json, const char *preset_name, char **out);

PRY_EXPORT int pry_bridge_reverse_ex(const char *bin_hex, char **out);

PRY_EXPORT int pry_bridge_feature_archive_ex(
    void *store,
    const char *report_json,
    const char *source,
    const char *save_path,
    char **out);

PRY_EXPORT int pry_bridge_feature_match_ex(void *store, const char *report_json, char **out);

PRY_EXPORT int pry_bridge_feature_store_json_ex(void *store, char **out);

PRY_EXPORT int pry_bridge_load_model_dir_ex(const char *dir, char **out);

PRY_EXPORT int pry_bridge_model_by_name_ex(const char *dir, const char *name, char **out);

PRY_EXPORT int pry_bridge_load_rules_dir_ex(const char *dir, char **out);

PRY_EXPORT int pry_bridge_rule_attck_map_ex(const char *dir, const char *imports_json, char **out);

PRY_EXPORT int pry_bridge_rule_c2_patterns_ex(const char *dir, const char *mitre_id, char **out);

#ifdef __cplusplus
}
#endif

#endif
