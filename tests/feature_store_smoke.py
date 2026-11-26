import ctypes, json, os, tempfile
dll_dir = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release")
dll = ctypes.CDLL(os.path.join(dll_dir, "pry_ffi.dll"))

dll.pry_rust_reverse.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_reverse.restype = ctypes.c_int
dll.pry_rust_feature_load.argtypes = [ctypes.c_char_p]
dll.pry_rust_feature_load.restype = ctypes.c_void_p
dll.pry_rust_feature_free.argtypes = [ctypes.c_void_p]
dll.pry_rust_feature_archive.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_feature_archive.restype = ctypes.c_int
dll.pry_rust_feature_match.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_feature_match.restype = ctypes.c_int
dll.pry_rust_feature_promote.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
dll.pry_rust_feature_promote.restype = ctypes.c_int
dll.pry_rust_feature_store_json.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_feature_store_json.restype = ctypes.c_int
dll.pry_rust_free_string.argtypes = [ctypes.c_char_p]

def c(s):
    return s.encode() if isinstance(s, str) else s

pe = b"\x4d\x5a" + bytes(62) + b"\x00" * 32 + b"NewApiXyz\x00" + bytes(range(1, 256))
hexbin = pe.hex()

out = ctypes.c_char_p()
rc = dll.pry_rust_reverse(c(hexbin), ctypes.byref(out))
assert rc == 0, f"reverse rc={rc}"
report = json.loads(out.value.decode())
dll.pry_rust_free_string(out)
print("reverse: unknown_features =", len(report["unknown_features"]))
assert len(report["unknown_features"]) > 0, "expected unknown features"

store_path = os.path.join(tempfile.gettempdir(), "pry_features.json")
if os.path.exists(store_path):
    os.remove(store_path)

store = dll.pry_rust_feature_load(b"")
assert store, "feature_load returned null"

report_json = c(json.dumps(report))
out2 = ctypes.c_char_p()
rc = dll.pry_rust_feature_archive(store, report_json, c("smoke_test"), c(store_path), ctypes.byref(out2))
assert rc == 0, f"archive rc={rc}"
added = json.loads(out2.value.decode())
dll.pry_rust_free_string(out2)
print("archive: added =", len(added), "features")
assert len(added) > 0

out3 = ctypes.c_char_p()
rc = dll.pry_rust_feature_match(store, report_json, ctypes.byref(out3))
assert rc == 0, f"match rc={rc}"
match = json.loads(out3.value.decode())
dll.pry_rust_free_string(out3)
print("match: known =", len(match["known"]), "archived =", len(match["archived"]), "novel =", len(match["novel"]))

rc = dll.pry_rust_feature_promote(store, ctypes.c_uint32(added[0]["id"]))
assert rc == 0, f"promote rc={rc}"
print("promote: ok, feature", added[0]["id"], "now known")

out4 = ctypes.c_char_p()
rc = dll.pry_rust_feature_store_json(store, ctypes.byref(out4))
assert rc == 0
store_json = json.loads(out4.value.decode())
dll.pry_rust_free_string(out4)
print("store: total =", len(store_json["features"]))

with open(store_path, "r") as f:
    saved = json.load(f)
print("store file persisted:", len(saved["features"]), "features")
assert len(saved["features"]) == len(store_json["features"])

dll.pry_rust_feature_free(store)
print("feature_store_smoke ok")
