import ctypes
import json
import sys
import os

dll_dir = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release")
dll = ctypes.CDLL(os.path.join(dll_dir, "pry_ffi.dll"))

dll.pry_rust_model_new.argtypes = [ctypes.c_char_p]*5 + [ctypes.c_uint32]
dll.pry_rust_model_new.restype = ctypes.c_void_p
dll.pry_rust_model_free.argtypes = [ctypes.c_void_p]
dll.pry_rust_run_scan.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_run_scan.restype = ctypes.c_int
dll.pry_rust_free_string.argtypes = [ctypes.c_char_p]

states = [
    {"id":0,"label":"idle","terminal":False},
    {"id":1,"label":"sending","terminal":False},
    {"id":2,"label":"receiving","terminal":False},
    {"id":3,"label":"closed","terminal":True},
]
actions = [
    {"id":10,"label":"send_head","fields":["a","b"]},
    {"id":11,"label":"recv_res","fields":["a"]},
    {"id":12,"label":"close","fields":[]},
]
rules = [
    {"from":0,"to":1,"trigger":10,"actor":"client"},
    {"from":1,"to":2,"trigger":11,"actor":"server"},
    {"from":2,"to":3,"trigger":12,"actor":"client"},
    {"from":0,"to":3,"trigger":12,"actor":"client","guard":"auth"},
]
interactions = [
    {"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"GET /"},{"actor":"server","ref_id":11},{"actor":"client","ref_id":12}]},
    {"id":2,"steps":[{"actor":"client","ref_id":99}]},
    {"id":3,"steps":[{"actor":"client","ref_id":10,"payload":"a" * 64}]},
]

model = dll.pry_rust_model_new(b"http2", b"0.9", json.dumps(states).encode("utf-8"), json.dumps(actions).encode("utf-8"), json.dumps(rules).encode("utf-8"), ctypes.c_uint32(1024))
assert model, "model_new returned null"
print("model_new ok, ptr=", model)

out = ctypes.c_char_p()
rc = dll.pry_rust_run_scan(model, json.dumps(interactions).encode("utf-8"), ctypes.byref(out))
assert rc == 0, f"run_scan rc={rc}"
assert out, "run_scan out is null"
payload = json.loads(out.value.decode("utf-8"))
print("report keys:", sorted(payload.keys()))
print("triggered_count:", payload["triggered_count"])
for t in payload["triggered"]:
    n = sum(len(f["anomalies"]) for f in t["findings"])
    print("  interaction", t["interaction_id"], "anomalies:", n, "final_state:", t["final_state"])
dll.pry_rust_free_string(out)
dll.pry_rust_model_free(model)
print("ffi_smoke ok")
