#include <assert.h>
#include <stdio.h>
#include "bridge.h"

int main(void) {
    const char *states =
        "[{\"id\":0,\"label\":\"idle\",\"terminal\":false},"
        "{\"id\":1,\"label\":\"running\",\"terminal\":true}]";
    const char *actions =
        "[{\"id\":10,\"label\":\"exec\",\"fields\":[\"cmd\"]},"
        "{\"id\":11,\"label\":\"net_probe\",\"fields\":[\"host\"]}]";
    const char *rules =
        "[{\"from\":0,\"to\":1,\"trigger\":10,\"actor\":\"client\"},"
        "{\"from\":0,\"to\":1,\"trigger\":11,\"actor\":\"client\",\"guard\":\"sandbox_check\"}]";
    const char *isolation =
        "{\"flags\":[\"no_network\",\"no_persistence\",\"memory_cap\",\"process_lock\"],\"memory_cap_mb\":512}";
    const char *deception =
        "{\"frozen_clock\":1735689600,\"mac\":\"3C:5A:B4:11:22:33\",\"hide_virt_bits\":true,\"device_fingerprint\":{}}";
    const char *samples =
        "[{\"sample\":\"a.exe\",\"interaction\":{\"id\":1,\"steps\":[{\"actor\":\"client\",\"ref_id\":10,\"payload\":\"calc.exe\"}]},"
        "\"probe_hits\":[{\"vector\":\"cpu_id_virt\",\"evaded\":true,\"detail\":\"masked\"}]}]";

    void *session = pry_bridge_sandbox_new("win", "1", states, actions, rules, 1024, isolation, deception);
    assert(session != NULL);

    pry_result_t res = pry_bridge_sandbox_run(session, samples);
    assert(res.rc == 0);
    assert(res.payload != NULL);
    assert(res.payload[0] != 0);

    pry_bridge_free_string(res.payload);
    pry_bridge_sandbox_free(session);
    printf("sandbox_smoke ok\n");
    return 0;
}
