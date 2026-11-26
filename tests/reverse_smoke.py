import ctypes, json, os
dll_dir = os.path.join(os.path.dirname(__file__), "..", "crates", "target", "release")
dll = ctypes.CDLL(os.path.join(dll_dir, "pry_ffi.dll"))

dll.pry_rust_reverse.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p)]
dll.pry_rust_reverse.restype = ctypes.c_int

pe = b"\x4d\x5a\x00\x00" + bytes(62) + b"\x00" * 32
data = pe + b"CreateRemoteThread\x00" + b"\x90" * 8
hexbin = data.hex()

out = ctypes.c_char_p()
rc = dll.pry_rust_reverse(hexbin.encode(), ctypes.byref(out))
assert rc == 0, f"reverse rc={rc}"
report = json.loads(out.value.decode())
print("format:", report["format"])
print("bytes:", report["bytes"])
print("string_count:", report["signature"]["string_count"])
print("import_hints:", report["signature"]["import_hints"])
print("entropy:", round(report["signature"]["entropy"], 3))
print("disasm lines:", len(report["disassembly"]))
print("first disasm:", report["disassembly"][0] if report["disassembly"] else None)
print("pseudocode head:", report["pseudocode"].splitlines()[:3])
print("reverse_smoke ok")
