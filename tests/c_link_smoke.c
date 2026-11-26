#include "bridge.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>

int main(void) {
    const char *states =
        "[{\"id\":0,\"label\":\"idle\",\"terminal\":false},"
        "{\"id\":1,\"label\":\"sending\",\"terminal\":false},"
        "{\"id\":2,\"label\":\"receiving\",\"terminal\":false},"
        "{\"id\":3,\"label\":\"closed\",\"terminal\":true}]";
    const char *actions =
        "[{\"id\":10,\"label\":\"send_head\",\"fields\":[\"a\",\"b\"]},"
        "{\"id\":11,\"label\":\"recv_res\",\"fields\":[\"a\"]},"
        "{\"id\":12,\"label\":\"close\",\"fields\":[]}]";
    const char *rules =
        "[{\"from\":0,\"to\":1,\"trigger\":10,\"actor\":\"client\"},"
        "{\"from\":1,\"to\":2,\"trigger\":11,\"actor\":\"server\"},"
        "{\"from\":2,\"to\":3,\"trigger\":12,\"actor\":\"client\"}]";
    const char *interactions =
        "[{\"id\":1,\"steps\":[{\"actor\":\"client\",\"ref_id\":10,\"payload\":\"GET /\"},"
        "{\"actor\":\"server\",\"ref_id\":11},"
        "{\"actor\":\"client\",\"ref_id\":12}]},"
        "{\"id\":2,\"steps\":[{\"actor\":\"client\",\"ref_id\":99}]},"
        "{\"id\":3,\"steps\":[{\"actor\":\"client\",\"ref_id\":10,\"payload\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}]";

    void *model = pry_bridge_model_new("http2", "0.9", states, actions, rules, 1024);
    assert(model != NULL);

    pry_result_t res = pry_bridge_run_scan(model, interactions);
    assert(res.rc == 0);
    assert(res.payload != NULL);
    assert(res.payload[0] != 0);

    pry_bridge_free_string(res.payload);
    pry_bridge_model_free(model);

    printf("c_link_smoke ok\n");
    return 0;
}
