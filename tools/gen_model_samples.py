import json
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "examples", "model_scans")
os.makedirs(OUT, exist_ok=True)


def step(actor, ref, payload=None):
    s = {"actor": actor, "ref_id": ref}
    if payload is not None:
        s["payload"] = payload
    return s


def interaction(iid, note, steps):
    return {"id": iid, "note": note, "steps": steps}


def write(name, model, description, interactions, expected):
    doc = {
        "model": model,
        "description": description,
        "expected": expected,
        "interactions": interactions,
    }
    with open(os.path.join(OUT, name + ".json"), "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


x = "x" * 1

tcp = [
    interaction(
        1,
        "clean three-way handshake, ends in established (3 steps, no findings expected)",
        [
            step("server", 102, ""),
            step("client", 103, "send_syn_ack window"),
            step("client", 106, ""),
        ],
    ),
    interaction(
        2,
        "data segment arriving while in syn_rcvd: no transition exists from syn_rcvd on seg_data, protocol_violation expected at step 2",
        [
            step("server", 102, ""),
            step("client", 103, "send_syn_ack window"),
            step("client", 108, "segment data"),
        ],
    ),
    interaction(
        3,
        "open without the send_syn guard material, authz guard failure expected at step 0",
        [step("client", 101, "open dst port")],
    ),
    interaction(
        4,
        "seg_data payload one byte over the 65535 model limit, resource critical expected at step 3",
        [
            step("server", 102, ""),
            step("client", 103, "send_syn_ack window"),
            step("client", 106, ""),
            step("client", 108, "data " + x * 65536),
        ],
    ),
]
write(
    "tcp",
    "tcp",
    "TCP RFC 793 anomaly samples: clean handshake, data in syn_rcvd (undefined transition), open without send_syn (guard failure), and a 65536-byte segment (over the model's 65535 limit).",
    tcp,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "0->1 via listen (102), 1->4 via syn-ack (103, guard send_syn_ack in payload), 4->4 via seg_ack (106); three steps, established is non-terminal but the trace is below the 4-step reachability threshold",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 2,
            "why": "seg_data (108) has no transition out of syn_rcvd (3): RFC 793 s2.4 only accepts an ACK-bearing segment there",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "authz",
            "severity": "high",
            "step": 0,
            "why": "open (101) from closed carries guard send_syn; payload 'open dst port' omits it, so the transition is rejected as a guard failure",
        },
        {
            "id": 4,
            "expect": "anomaly",
            "class": "resource",
            "severity": "critical",
            "step": 3,
            "why": "segment payload is 65537 bytes ('data ' + 65536 x's), over the model's 65535 max_payload",
        },
    ],
)

http2 = [
    interaction(
        1,
        "idle to open data stream with end_stream, then close from half_closed_remote: terminal state, no findings expected",
        [
            step("client", 103, "odd_stream headers"),
            step("client", 104, "window data"),
            step("client", 104, "end_stream data"),
            step("client", 104, "read_done data"),
        ],
    ),
    interaction(
        2,
        "GOAWAY sent while a stream is open: no GOAWAY transition out of open, protocol_violation expected at step 1",
        [step("client", 103, "odd_stream headers"), step("client", 110, "graceful goaway")],
    ),
    interaction(
        3,
        "DATA frame sent from idle (before any HEADERS opened a stream), protocol_violation expected at step 0",
        [step("client", 104, "window data")],
    ),
    interaction(
        4,
        "DATA frame one byte over the 16384 frame limit, resource critical expected at step 1",
        [
            step("client", 103, "odd_stream headers"),
            step("client", 104, "window " + x * 16381),
        ],
    ),
]
write(
    "http2",
    "http2",
    "HTTP/2 RFC 9113 anomaly samples: clean stream lifecycle to closed, GOAWAY mid-stream (undefined transition), DATA from idle (undefined transition), and a 16385-byte DATA frame (over the 16384 limit).",
    http2,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "HEADERS (103, odd_stream) opens stream 0->1; DATA with window keeps it open (1->1); DATA with end_stream closes it (1->4); then read_done takes it to terminal closed, so no reachability marker fires",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 1,
            "why": "GOAWAY (110) is only defined from idle (0); from open (1) the frame is undefined per RFC 9113 s6.7, so the step is rejected",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 0,
            "why": "DATA (104) has no transition out of idle (0); RFC 9113 s5.1 requires a HEADERS frame to open a stream first",
        },
        {
            "id": 4,
            "expect": "anomaly",
            "class": "resource",
            "severity": "critical",
            "step": 1,
            "why": "DATA payload is 16385 bytes, over the model's 16384 max frame limit",
        },
    ],
)

dns = [
    interaction(
        1,
        "A query answered with a count, completes the lookup cleanly",
        [step("client", 100, "qname qtype A"), step("client", 107, "ancount_gt_0")],
    ),
    interaction(
        2,
        "AXFR issued without zone authorization, authz guard failure expected at step 0",
        [step("client", 105, "axfr zone")],
    ),
    interaction(
        3,
        "new A query issued while a previous query is pending: no transition out of query_sent on query_a, protocol_violation expected at step 1",
        [step("client", 101, "ptr qname"), step("client", 100, "qname qtype A")],
    ),
    interaction(
        4,
        "response answer one byte over the 4096 message limit, resource critical expected at step 1",
        [
            step("client", 100, "qname qtype A"),
            step("server", 107, "rcode_noerror " + x * 4086),
        ],
    ),
]
write(
    "dns",
    "dns",
    "DNS RFC 6891 anomaly samples: clean A lookup, AXFR without zone auth (guard failure), a second query while one is pending (undefined transition), and a 4097-byte message (over the model's 4096 limit).",
    dns,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "query_a (100) idle->query_sent; response_answer (107) with ancount_gt_0 in the payload goes query_sent->complete (terminal), so nothing is flagged",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "authz",
            "severity": "high",
            "step": 0,
            "why": "AXFR (105) from idle carries guard auth_zone; the payload names the zone but not the authorization marker, so the transfer is rejected",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 1,
            "why": "a second query while the first is pending: no transition out of query_sent (1) on query_a/ptr; RFC 6891 s3.5 forbids re-querying in flight without a fresh transaction",
        },
        {
            "id": 4,
            "expect": "anomaly",
            "class": "resource",
            "severity": "critical",
            "step": 1,
            "why": "response payload is 4097 bytes, over the model's 4096 message limit",
        },
    ],
)

redis = [
    interaction(
        1,
        "connect to an open instance then PING: idle self-loop, no findings expected",
        [step("client", 100, "no_requirepass"), step("client", 103, "")],
    ),
    interaction(
        2,
        "AUTH attempted while subscribed: no transition out of subscribed on AUTH, protocol_violation expected at step 2",
        [
            step("client", 100, "no_requirepass"),
            step("client", 114, "channel subscribe"),
            step("client", 101, "password"),
        ],
    ),
    interaction(
        3,
        "EXEC after WATCH without the watched key being unchanged, authz guard failure expected at step 2",
        [
            step("client", 100, "no_requirepass"),
            step("client", 112, "watch key"),
            step("client", 110, "exec"),
        ],
    ),
]
write(
    "redis",
    "redis",
    "Redis RESP 2 anomaly samples: clean connect + PING, AUTH while subscribed (undefined transition), and EXEC after WATCH without watch_key_unchanged (guard failure).",
    redis,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "connect with no_requirepass goes disconnected->idle; PING is an idle self-loop, no findings",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 2,
            "why": "AUTH has no transition out of subscribed (4); Redis rejects non-subscribe commands in pub/sub mode per the command state machine",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "authz",
            "severity": "high",
            "step": 2,
            "why": "EXEC after WATCH requires the watch_key_unchanged guard; the payload only says 'exec', so the transaction is refused",
        },
    ],
)

tls = [
    interaction(
        1,
        "server hello, certificate, and client finished: reaches established, no findings expected",
        [
            step("server", 101, "version_compat cipher"),
            step("server", 102, "hmac chain"),
            step("server", 104, "verify_data_match finished"),
        ],
    ),
    interaction(
        2,
        "application data sent right after server hello: no app_data transition out of server_hello, protocol_violation expected at step 1",
        [
            step("server", 101, "version_compat cipher"),
            step("client", 106, "app_traffic plaintext"),
        ],
    ),
    interaction(
        3,
        "server hello without version negotiation, authz guard failure expected at step 0",
        [step("server", 101, "cipher only")],
    ),
    interaction(
        4,
        "early-data path then application payload one byte over the 16384 record limit, resource critical expected at step 3",
        [
            step("client", 107, "psk_binder_ok early_data"),
            step("client", 104, "verify_data_match finished"),
            step("client", 106, "app_traffic plaintext"),
            step("client", 106, x * 16385),
        ],
    ),
]
write(
    "tls",
    "tls",
    "TLS 1.3 RFC 8446 anomaly samples: clean hello + certificate + finished to established, app data immediately after server hello (undefined transition), hello without version_compat (guard failure), and a 16385-byte record (over the model's 16384 limit).",
    tls,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "server_hello (101, version_compat) 0->1; enc_certificate (102, hmac) 1->4; enc_finished (104, verify_data_match) 4->5 established; three accepted steps, no findings",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 1,
            "why": "app_data (106) is not defined out of server_hello (1) in RFC 8446 s6; encrypted application data may only flow after the handshake completes",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "authz",
            "severity": "high",
            "step": 0,
            "why": "server_hello from initial carries guard version_compat; the payload omits the negotiated-version marker, so the transition is a guard failure",
        },
        {
            "id": 4,
            "expect": "anomaly",
            "class": "resource",
            "severity": "critical",
            "step": 3,
            "why": "record payload is 16385 bytes, one over the model's 16384 max_payload; the client self-loop on app_data in established accepts the transition but rejects the size",
        },
    ],
)

mqtt = [
    interaction(
        1,
        "CONNECT then accepted CONNACK: reaches connected, no findings expected",
        [step("client", 100, "connect client_id"), step("server", 101, "reason_accept")],
    ),
    interaction(
        2,
        "PUBLISH before CONNECT: no publish transition out of disconnected, protocol_violation expected at step 0",
        [step("client", 102, "publish topic qos0")],
    ),
    interaction(
        3,
        "CONNACK whose reason matches none of accept, session_present, or reason_reject, authz guard failure expected at step 1",
        [step("client", 100, "connect client_id"), step("server", 101, "CONNACK rejected by broker")],
    ),
    interaction(
        4,
        "PINGREQ sent while still connecting: no ping transition out of connecting, protocol_violation expected at step 1",
        [step("client", 100, "connect client_id"), step("client", 111, "ping")],
    ),
    interaction(
        5,
        "full QoS 2 publish flow; every transition is valid, but MQTT has no terminal state, so the engine appends its non-terminating state_reachability marker at the final step",
        [
            step("client", 100, "connect client_id"),
            step("server", 101, "reason_accept"),
            step("client", 102, "qos_eq_2 publish"),
            step("server", 104, "qos2_rec pubrec"),
            step("client", 105, "qos2_rel pubrel"),
            step("server", 106, "qos2_done pubcomp"),
        ],
    ),
]
write(
    "mqtt",
    "mqtt",
    "MQTT 5.0 anomaly samples: clean CONNECT + CONNACK, PUBLISH before CONNECT (undefined transition), a CONNACK reason matching no guard (guard failure), PINGREQ while connecting (undefined transition), and a complete QoS 2 flow that trips the non-terminating reachability marker because MQTT defines no terminal state.",
    mqtt,
    [
        {
            "id": 1,
            "expect": "clean",
            "why": "CONNECT (100) disconnected->connecting; CONNACK (101) with reason_accept in the payload resolves the multi-guard CONNACK set to connected; two steps, nothing flagged",
        },
        {
            "id": 2,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 0,
            "why": "PUBLISH has no transition out of disconnected (0): MQTT 5.0 s3.1 requires the session to be established before any PUBLISH",
        },
        {
            "id": 3,
            "expect": "anomaly",
            "class": "authz",
            "severity": "high",
            "step": 1,
            "why": "CONNACK (101) has three guard variants (reason_accept, session_present, reason_reject); a reason matching none of them is rejected as a guard failure",
        },
        {
            "id": 4,
            "expect": "anomaly",
            "class": "protocol_violation",
            "severity": "high",
            "step": 1,
            "why": "PINGREQ has no transition out of connecting (1); keep-alive packets are only legal in a connected session",
        },
        {
            "id": 5,
            "expect": "anomaly",
            "class": "state_reachability",
            "severity": "medium",
            "step": 5,
            "why": "the full QoS 2 flow is every transition valid (CONNECT, CONNACK accept, PUBLISH qos2, PUBREC, PUBREL, PUBCOMP), but MQTT 5.0 defines no terminal state, so the engine's non-terminating reachability marker fires on the final step",
        },
    ],
)

names = sorted(f[:-5] for f in os.listdir(OUT) if f.endswith(".json"))
print("generated:", names)
