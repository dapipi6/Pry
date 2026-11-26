import os, struct, random, json

out = os.path.join(os.path.dirname(__file__), "..", "examples", "bins")
os.makedirs(out, exist_ok=True)

def pe_shell(stub_b):
    dos = bytearray(b"MZ" + b"\x00" * 0x3a)
    dos += struct.pack("<I", 0x80)
    dos += b"PE\0\0"
    dos += struct.pack("<HII", 2, 0x64, 0)
    dos += struct.pack("<IIIII", 0, 0, 0, 0x2000, 0)
    dos += struct.pack("<H", 2)
    dos += b"\x00" * (0x110 - len(dos))
    dos += b"\x40" * 4 + b"\x00" * 12
    return bytes(dos) + stub_b

pe = pe_shell(b"\xcc" * 4 + b"\xc3" + b"\x00" * 24)
open(os.path.join(out, "pe_shell.bin"), "wb").write(pe)

elf = bytearray(b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8)
elf += struct.pack("<HHI", 2, 3, 1)
elf += struct.pack("<QQ", 0x400000, 0x40)
elf += struct.pack("<Q", 0)
elf += struct.pack("<I", 0)
elf += struct.pack("<H", 64)
elf += struct.pack("<HHHH", 0, 0, 0, 0)
open(os.path.join(out, "elf_stub.bin"), "wb").write(bytes(elf))

random.seed(1337)
blob = bytes(random.getrandbits(8) for _ in range(1024))
open(os.path.join(out, "high_entropy.bin"), "wb").write(blob)

imp = b"\x00" + b"LoadLibraryA\x00" + b"GetModuleHandleA\x00" + b"GetProcAddress\x00"
clean = pe_shell(b"\xe8\x00\x00\x00\x00\xc3" + imp + b"\x00" * 40)
open(os.path.join(out, "clean_program.bin"), "wb").write(clean)

mal_imp = b"\x00"
for s in [b"CreateRemoteThread", b"VirtualAlloc", b"WriteProcessMemory",
          b"NtWriteVirtualMemory", b"SetWindowsHookEx", b"CreateService",
          b"StartService", b"rundll32", b"schtasks", b"mimikatz"]:
    mal_imp += s + b"\x00"
mal = pe_shell(b"\xcc" * 4 + b"\xe8\x00\x00\x00\x00\xc3" + mal_imp + b"\x00" * 32)
open(os.path.join(out, "dropper_mal.bin"), "wb").write(mal)

def xor_stub():
    key = 0x5a
    payload_off = 0x40
    plain = (b".text\x00\x00\x00kernel32.dll\x00\x00\x00\x00"
             b"CreateRemoteThread\x00VirtualAllocEx\x00"
             b"WriteProcessMemory\x00RegSetValueExW\x00ransom_note.txt\x00")
    xored = bytes(b ^ key for b in plain)
    buf = bytearray(payload_off)
    buf[0] = 0xB8; buf[1:5] = payload_off.to_bytes(4, "little")   
    buf[5] = 0xB9; buf[6:10] = len(plain).to_bytes(4, "little")  
    buf[10] = 0x80; buf[11] = 0x28; buf[12] = key                
    buf[13] = 0x40                                               
    buf[14] = 0xE2; buf[15] = 0xFA                              
    buf[16] = 0xC3                                               
    buf.extend(xored)
    return bytes(buf)

open(os.path.join(out, "xor_stub.bin"), "wb").write(xor_stub())

def probe_pe():
    
    
    
    
    
    
    
    PE = 0x80
    IMPDIR = 0x180
    IAT = 0x190
    DLL = 0x1B0
    HINT = 0x1D0
    CODE = 0x200
    TOTAL = 0x210
    b = bytearray(TOTAL)
    b[0] = 0x4D; b[1] = 0x5A
    struct.pack_into("<I", b, 0x3C, PE)
    b[PE:PE + 4] = b"PE\0\0"
    coff = PE + 4
    struct.pack_into("<H", b, coff, 0x14C)          
    struct.pack_into("<H", b, coff + 2, 0)          
    struct.pack_into("<H", b, coff + 16, 0x40)      
    opt = coff + 20
    struct.pack_into("<H", b, opt, 0x10B)          
    struct.pack_into("<I", b, opt + 0x10, CODE)    
    struct.pack_into("<I", b, opt + 0x68, IMPDIR)  
    struct.pack_into("<I", b, opt + 0x6C, 0x10)   
    struct.pack_into("<I", b, IMPDIR, IAT)         
    struct.pack_into("<I", b, IMPDIR + 12, DLL)    
    struct.pack_into("<I", b, IMPDIR + 16, IAT)    
    b[DLL:DLL + 13] = b"kernel32.dll\0"
    struct.pack_into("<I", b, IAT, HINT)           
    struct.pack_into("<I", b, IAT + 4, 0)          
    b[HINT:HINT + 2] = struct.pack("<H", 14)
    b[HINT + 2:HINT + 16] = b"GetProcAddress\0"
    code = bytes([0xB8, 0x01, 0, 0, 0,      
                  0x0F, 0xA2,                
                  0xB8, 0xD0, 0x01, 0, 0,    
                  0xFF, 0xD0,                
                  0xC3])                    
    b[CODE:CODE + len(code)] = code
    return bytes(b)

open(os.path.join(out, "probe_pe.bin"), "wb").write(probe_pe())

index = {
    "corpus": "pry reverse-engineering test samples",
    "note": "real parseable binary structures feeding the reverse pipeline",
    "files": {
        "pe_shell.bin": "minimal PE with DOS stub + int3 pad + ret",
        "elf_stub.bin": "ELF64 x86-64 header stub",
        "high_entropy.bin": "1024-byte random shellcode-style blob",
        "clean_program.bin": "PE with a normal import table (LoadLibrary/GetModuleHandle/GetProcAddress)",
        "dropper_mal.bin": "PE dropper with a malicious import table (process injection + service persistence APIs)",
        "xor_stub.bin": "self-decrypting XOR stub (mov/loop/xor byte [eax]) for the bounded dynamic unpacker; decrypts hidden kernel32 imports in-place",
        "probe_pe.bin": "PE with an anti-analysis probe at the entry point (CPUID + IAT call to kernel32!GetProcAddress); exercises the dynamic unpacker's probe-observation and import-table resolution (real API name, labeled-synthetic return values)",
    },
}
open(os.path.join(out, "corpus.json"), "w").write(json.dumps(index, indent=2))
print("corpus generated:", os.listdir(out))
