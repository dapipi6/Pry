import ctypes, json, os
dll_dir = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release")
dll = ctypes.CDLL(os.path.join(dll_dir, "pry_ffi.dll"))

def cstr(s):
    return s.encode("utf-8")

states = json.dumps([{"id":0,"label":"idle","terminal":False},{"id":1,"label":"running","terminal":True}])
actions = json.dumps([{"id":10,"label":"exec","fields":["cmd"]},{"id":11,"label":"net_probe","fields":["host"]}])
rules = json.dumps([{"from":0,"to":1,"trigger":10,"actor":"client"},{"from":0,"to":1,"trigger":11,"actor":"client","guard":"sandbox_check"}])
isolation = json.dumps({"flags":["no_network","no_persistence","memory_cap","process_lock"],"memory_cap_mb":512})
deception = json.dumps({"frozen_clock":1735689600,"mac":"3C:5A:B4:11:22:33","hide_virt_bits":True,"device_fingerprint":{}})

samples = [
    {"sample":"a.exe","interaction":{"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"calc.exe"}]},"probe_hits":[{"vector":"cpu_id_virt","evaded":True,"detail":"masked"},{"vector":"clock_drift","evaded":True,"detail":"frozen"}]},
    {"sample":"b.exe","interaction":{"id":2,"steps":[{"actor":"client","ref_id":11,"payload":"10.0.0.5"}]},"probe_hits":[{"vector":"mac_vendor","evaded":False,"detail":"vmware prefix"}]},
]

dll.pry_rust_sandbox_new.argtypes = [ctypes.c_char_p]*5 + [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p]
dll.pry_rust_sandbox_new.restype = ctypes.c_void_p
sess = dll.pry_rust_sandbox_new(cstr("win"), cstr("1"), cstr(states), cstr(actions), cstr(rules), ctypes.c_uint32(1024), cstr(isolation), cstr(deception))
assert sess, "sandbox_new returned null"

out = ctypes.c_char_p()
dll.pry_rust_sandbox_run.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_sandbox_run.restype = ctypes.c_int
rc = dll.pry_rust_sandbox_run(sess, cstr(json.dumps(samples)), ctypes.byref(out))
assert rc == 0, f"sandbox_run rc={rc}"

payload = json.loads(out.value.decode("utf-8"))
print("sandbox keys:", sorted(payload.keys()))
print("deception_axes:", payload["deception_axes"])
print("isolation_flags:", payload["isolation_flags"])
print("probes_evaded:", payload["probes_evaded"], "probes_total:", payload["probes_total"])
print("anomaly_summary:", payload["anomaly_summary"])
print("inner report triggered_count:", payload["report"]["triggered_count"])

dll.pry_rust_free_string.argtypes = [ctypes.c_char_p]
dll.pry_rust_sandbox_free.argtypes = [ctypes.c_void_p]
dll.pry_rust_free_string(out)
dll.pry_rust_sandbox_free(sess)
print("sandbox_smoke ok")
