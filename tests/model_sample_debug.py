import ctypes, json, os

base = os.path.join(os.path.dirname(__file__), "..")
dll = ctypes.CDLL(os.path.join(base, "crates", "target", "release", "pry_ffi.dll"))

def c(s): return ctypes.c_char_p(s.encode())

dll.pry_rust_model_new.restype = ctypes.c_void_p
dll.pry_rust_model_new.argtypes = [ctypes.c_char_p] * 5 + [ctypes.c_uint32]
dll.pry_rust_model_free.argtypes = [ctypes.c_void_p]
dll.pry_rust_run_scan.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_model_by_name.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_free_string.argtypes = [ctypes.c_char_p]

def call_out(fn, *args):
    out = ctypes.c_char_p()
    rc = fn(*args, ctypes.byref(out))
    if rc != 0:
        return None, rc
    s = out.value
    dll.pry_rust_free_string(out)
    return s, rc

models_dir = os.path.join(base, "models")
samples_dir = os.path.join(base, "examples", "model_scans")

for name in ["tcp", "http2", "dns", "redis", "tls", "mqtt"]:
    mraw, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c(name))
    assert rc == 0, name
    m = json.loads(mraw.decode())
    h = dll.pry_rust_model_new(
        c(m["name"]), c(m["version"]),
        c(json.dumps(m["states"])), c(json.dumps(m["actions"])), c(json.dumps(m["rules"])),
        ctypes.c_uint32(m["max_payload"]),
    )
    assert h is not None, name
    doc = json.load(open(os.path.join(samples_dir, name + ".json")))
    for inter in doc["interactions"]:
        out, rc = call_out(dll.pry_rust_run_scan, h, c(json.dumps([inter])))
        rep = json.loads(out.decode())
        note = inter.get("note", "")[:58]
        if rep["triggered"]:
            for t in rep["triggered"]:
                for f in t["findings"]:
                    for a in f["anomalies"]:
                        print(f"{name} id={inter['id']} {a['class']}/{a['severity']}: {a['detail']}  [{note}]")
        else:
            print(f"{name} id={inter['id']} clean  [{note}]")
    dll.pry_rust_model_free(h)
print()
print("model_sample_debug ok")
