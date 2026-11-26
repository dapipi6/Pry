import ctypes, json, os, sys

dll_path = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release", "pry_ffi.dll")
dll = ctypes.CDLL(dll_path)

base = os.path.join(os.path.dirname(__file__), "..")
rules_dir = os.path.join(base, "rules")
models_dir = os.path.join(base, "models")

def c(s): return ctypes.c_char_p(s.encode())

def free(ptr):
    dll.pry_rust_free_string(ptr)

def call_out(fn, *args, extra=0):
    out = ctypes.c_void_p()
    rc = fn(*args, ctypes.byref(out))
    if rc != 0:
        return None, rc
    s = ctypes.string_at(out)
    free(out)
    return s, rc

print("== load rules dir ==")
data, rc = call_out(dll.pry_rust_load_rules_dir, c(rules_dir))
print("rc:", rc, "files:", data.decode())

print("\n== attck map: CreateRemoteThread / VirtualAllocEx / UnknownAPI ==")
imports = json.dumps(["CreateRemoteThread", "VirtualAllocEx", "UnknownAPI"])
data, rc = call_out(dll.pry_rust_rule_attck_map, c(rules_dir), c(imports))
print("rc:", rc, "mapped:", data.decode())

print("\n== c2 patterns: all ==")
data, rc = call_out(dll.pry_rust_rule_c2_patterns, c(rules_dir), c("all"))
print("rc:", rc, "count:", len(json.loads(data.decode())))

print("\n== c2 patterns: T1071 ==")
data, rc = call_out(dll.pry_rust_rule_c2_patterns, c(rules_dir), c("T1071"))
print("rc:", rc, "matches:", [p["id"] for p in json.loads(data.decode())])

print("\n== new tcp model loads + 11 states ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("tcp"))
m = json.loads(data.decode())
print("rc:", rc, "name:", m["name"], "ver:", m["version"], "states:", len(m["states"]), "rules:", len(m["rules"]))

print("\n== redis model loads ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("redis"))
m = json.loads(data.decode())
print("rc:", rc, "states:", len(m["states"]), "actions:", len(m["actions"]), "rules:", len(m["rules"]))

print("\n== tls model loads ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("tls"))
m = json.loads(data.decode())
print("rc:", rc, "name:", m["name"], "states:", len(m["states"]), "rules:", len(m["rules"]))

print("\n== mqtt model loads ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("mqtt"))
m = json.loads(data.decode())
print("rc:", rc, "states:", len(m["states"]), "rules:", len(m["rules"]))

print("\n== http2 model loads ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("http2"))
m = json.loads(data.decode())
print("rc:", rc, "states:", len(m["states"]), "rules:", len(m["rules"]))

print("\n== dns model loads ==")
data, rc = call_out(dll.pry_rust_model_by_name, c(models_dir), c("dns"))
m = json.loads(data.decode())
print("rc:", rc, "states:", len(m["states"]), "rules:", len(m["rules"]))

print("\nrule_smoke ok")
