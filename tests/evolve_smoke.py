import ctypes, json, os
dll_dir = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release")
dll = ctypes.CDLL(os.path.join(dll_dir, "pry_ffi.dll"))

states = json.dumps([
    {"id":0,"label":"idle","terminal":False},
    {"id":1,"label":"sending","terminal":False},
    {"id":2,"label":"receiving","terminal":False},
    {"id":3,"label":"closed","terminal":True},
])
actions = json.dumps([
    {"id":10,"label":"send_head","fields":["method","path"]},
    {"id":11,"label":"recv_res","fields":["status"]},
    {"id":12,"label":"close","fields":[]},
])
rules = json.dumps([
    {"from":0,"to":1,"trigger":10,"actor":"client"},
    {"from":1,"to":2,"trigger":11,"actor":"server"},
    {"from":2,"to":3,"trigger":12,"actor":"client"},
])

dll.pry_rust_model_new.argtypes = [ctypes.c_char_p]*5 + [ctypes.c_uint32]
dll.pry_rust_model_new.restype = ctypes.c_void_p
model = dll.pry_rust_model_new(b"http2", b"0.9", states.encode(), actions.encode(), rules.encode(), ctypes.c_uint32(1024))
assert model, "model_new null"

seed = json.dumps({"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"GET /"},{"actor":"server","ref_id":11}]})

dll.pry_rust_evolve.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_evolve.restype = ctypes.c_int
out = ctypes.c_char_p()
for preset in ["quick","standard","deep","evasion"]:
    rc = dll.pry_rust_evolve(model, seed.encode(), preset.encode(), ctypes.byref(out))
    assert rc == 0, f"evolve({preset}) rc={rc}"
    rep = json.loads(out.value.decode())
    top = rep["best"][0]["fitness"] if rep["best"] else 0
    print(f"preset {preset}: gen={rep['generations']} pop={rep['population']} tested={rep['tested']} top_fitness={top} candidates={len(rep['best'])}")
    dll.pry_rust_free_string(out)

bad = dll.pry_rust_evolve(model, seed.encode(), b"bogus", ctypes.byref(out))
assert bad == -4, f"expected -4 for bad preset, got {bad}"
print("bad preset rc=-4 ok")

dll.pry_rust_model_free.argtypes = [ctypes.c_void_p]
dll.pry_rust_model_free(model)
print("evolve_smoke ok")
