use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    Raw,
}

impl BinaryFormat {
    pub fn detect(bytes: &[u8]) -> BinaryFormat {
        match bytes {
            _ if bytes.len() >= 2 && &bytes[..2] == b"MZ" => BinaryFormat::Pe,
            _ if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" => BinaryFormat::Elf,
            _ if bytes.len() >= 4 && &bytes[..4] == b"\xca\xfe\xba\xbe" => BinaryFormat::MachO,
            _ => BinaryFormat::Raw,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BinaryFormat::Pe => "pe",
            BinaryFormat::Elf => "elf",
            BinaryFormat::MachO => "macho",
            BinaryFormat::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StringHit {
    pub value: String,
    pub offset: u64,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeatureSignature {
    pub format: String,
    pub sha256_prefix: String,
    pub string_count: u32,
    pub import_hints: Vec<String>,
    pub entropy: f64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownKind {
    HighEntropy,
    OddString,
    IrregularControlFlow,
    UnmatchedImport,
}

impl UnknownKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnknownKind::HighEntropy => "high_entropy",
            UnknownKind::OddString => "odd_string",
            UnknownKind::IrregularControlFlow => "irregular_control_flow",
            UnknownKind::UnmatchedImport => "unmatched_import",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnknownFeature {
    pub kind: UnknownKind,
    pub fingerprint: String,
    pub detail: String,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReverseReport {
    pub format: BinaryFormat,
    pub bytes: u64,
    pub sections: Vec<Section>,
    pub strings: Vec<StringHit>,
    pub signature: FeatureSignature,
    pub disassembly: Vec<DisasmLine>,
    pub blocks: Vec<BasicBlock>,
    pub pseudocode: String,
    pub unknown_features: Vec<UnknownFeature>,
    pub unpack: UnpackReport,
    pub dyn_unpack: crate::unpacker::DynUnpackReport,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyWindow {
    pub offset: u64,
    pub entropy: f64,
    pub packed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnpackReport {
    pub packed: bool,
    pub packer: Option<String>,
    pub xor_key: Option<u8>,
    pub xor_region: Option<String>,
    pub recovered_sections: Vec<Section>,
    pub recovered_imports: Vec<String>,
    pub entropy_windows: Vec<EntropyWindow>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisasmLine {
    pub offset: u64,
    pub mnemonic: String,
    pub operands: String,
    pub is_branch: bool,
    pub target: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub successors: Vec<u64>,
}

pub fn extract_strings(bytes: &[u8], min_len: u32) -> Vec<StringHit> {
    const MAX_STRINGS: usize = 50_000;
    let mut out = Vec::new();
    let mut run_start: Option<u64> = None;
    for (i, b) in bytes.iter().enumerate() {
        let printable = (b' '..=0x7e).contains(b);
        if printable {
            if run_start.is_none() {
                run_start = Some(i as u64);
            }
        } else {
            if let Some(start) = run_start {
                let len = (i as u64) - start;
                if len >= (min_len as u64) {
                    const MAX_VALUE: usize = 4096;
                    let chunk = &bytes[start as usize..i];
                    let mut value = String::from_utf8_lossy(&chunk[..chunk.len().min(MAX_VALUE)]).into_owned();
                    if len as usize > MAX_VALUE {
                        value.push_str(" …truncated");
                    }
                    out.push(StringHit {
                        value,
                        offset: start,
                        length: len as u32,
                    });
                    if out.len() >= MAX_STRINGS {
                        return out;
                    }
                }
                run_start = None;
            }
        }
    }
    if let Some(start) = run_start {
        let len = bytes.len() as u64 - start;
        if len >= (min_len as u64) && out.len() < MAX_STRINGS {
            const MAX_VALUE: usize = 4096;
            let chunk = &bytes[start as usize..];
            let mut value = String::from_utf8_lossy(&chunk[..chunk.len().min(MAX_VALUE)]).into_owned();
            if len as usize > MAX_VALUE {
                value.push_str(" …truncated");
            }
            out.push(StringHit {
                value,
                offset: start,
                length: len as u32,
            });
        }
    }
    out
}

pub fn import_hints(strings: &[StringHit]) -> Vec<String> {
    const HINTS: [&str; 39] = [
        "LoadLibrary",
        "GetProcAddress",
        "VirtualAlloc",
        "CreateRemoteThread",
        "WriteProcessMemory",
        "NtWriteVirtualMemory",
        "NtUnmapViewOfSection",
        "RtlInitUnicodeString",
        "RegSetValue",
        "CreateFile",
        "CreateService",
        "SCManager",
        "schtasks",
        "rundll32",
        "powershell",
        "certutil",
        "bitsadmin",
        "mimikatz",
        "shellcode",
        "c2",
        "cobalt",
        "revshell",
        "reverse_tcp",
        "bind_tcp",
        "beacon",
        "implant",
        "dropper",
        "loader",
        "inject",
        "hook",
        "keylog",
        "keylogger",
        "screenshot",
        "clipboard",
        "priv",
        "secretdump",
        "lsass",
        "sddl",
        "token",
    ];
    let lowered: BTreeMap<String, ()> = strings
        .iter()
        .filter(|s| s.length >= 4)
        .map(|s| (s.value.to_lowercase(), ()))
        .collect();
    HINTS
        .iter()
        .filter(|h| lowered.contains_key(&h.to_lowercase()))
        .map(|h| h.to_string())
        .collect()
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for b in bytes {
        freq[*b as usize] += 1;
    }
    let total = bytes.len() as f64;
    freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = (c as f64) / total;
            -p.log2()
        })
        .sum()
}

pub fn capture_unknown(
    bytes: &[u8],
    strings: &[StringHit],
    signature: &FeatureSignature,
    blocks: &[BasicBlock],
) -> Vec<UnknownFeature> {
    let mut out = Vec::new();

    if signature.entropy >= 6.0 && signature.bytes >= 256 {
        out.push(UnknownFeature {
            kind: UnknownKind::HighEntropy,
            fingerprint: djb2_hex(bytes),
            detail: format!("entropy={:.3} bytes={}", signature.entropy, signature.bytes),
            offset: 0,
        });
    }

    let known = known_import_set();
    for s in strings.iter().filter(|s| s.length >= 8 && s.length <= 64) {
        if s.value.chars().any(|c| c.is_ascii_uppercase())
            && s.value.chars().any(|c| c.is_ascii_lowercase())
            && s.value.chars().any(|c| c.is_ascii_alphanumeric() && !c.is_ascii_alphabetic())
            && !known.contains(&s.value.to_lowercase())
        {
            out.push(UnknownFeature {
                kind: UnknownKind::UnmatchedImport,
                fingerprint: djb2_hex(s.value.as_bytes()),
                detail: s.value.clone(),
                offset: s.offset,
            });
        }
    }

    for s in strings.iter().filter(|s| s.length >= 16) {
        let sym = s.value.chars().filter(|c| c.is_ascii_uppercase() || c.is_ascii_lowercase()).count();
        let dig = s.value.chars().filter(|c| c.is_ascii_digit()).count();
        if (dig as f64 / s.length as f64) > 0.4 && (sym as f64 / s.length as f64) > 0.1 {
            out.push(UnknownFeature {
                kind: UnknownKind::OddString,
                fingerprint: djb2_hex(s.value.as_bytes()),
                detail: s.value.clone(),
                offset: s.offset,
            });
        }
    }

    let total = blocks.len();
    let branched = blocks.iter().filter(|b| b.successors.len() > 1).count();
    let fallthrough_orphan = blocks
        .iter()
        .filter(|b| b.successors.is_empty() && b.end >= blocks.iter().map(|x| x.end).max().unwrap_or(0))
        .count();
    if total >= 4 && (branched as f64 / total as f64) > 0.45 && fallthrough_orphan >= 1 {
        out.push(UnknownFeature {
            kind: UnknownKind::IrregularControlFlow,
            fingerprint: djb2_hex(
                format!("{total}|{branched}|{fallthrough_orphan}").as_bytes(),
            ),
            detail: format!(
                "blocks={} branched={} orphans={}",
                total, branched, fallthrough_orphan
            ),
            offset: 0,
        });
    }

    dedup_unknown(&mut out);
    out
}

fn known_import_set() -> std::collections::HashSet<String> {
    const HINTS: [&str; 39] = [
        "LoadLibrary",
        "GetProcAddress",
        "VirtualAlloc",
        "CreateRemoteThread",
        "WriteProcessMemory",
        "NtWriteVirtualMemory",
        "NtUnmapViewOfSection",
        "RtlInitUnicodeString",
        "RegSetValue",
        "CreateFile",
        "CreateService",
        "SCManager",
        "schtasks",
        "rundll32",
        "powershell",
        "certutil",
        "bitsadmin",
        "mimikatz",
        "shellcode",
        "c2",
        "cobalt",
        "revshell",
        "reverse_tcp",
        "bind_tcp",
        "beacon",
        "implant",
        "dropper",
        "loader",
        "inject",
        "hook",
        "keylog",
        "keylogger",
        "screenshot",
        "clipboard",
        "priv",
        "secretdump",
        "lsass",
        "sddl",
        "token",
    ];
    HINTS.iter().map(|h| h.to_lowercase()).collect()
}

fn dedup_unknown(v: &mut Vec<UnknownFeature>) {
    v.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    v.dedup_by(|a, b| a.fingerprint == b.fingerprint && a.kind == b.kind);
}

pub fn fingerprint(bytes: &[u8]) -> FeatureSignature {
    let strings = extract_strings(bytes, 4);
    let mut imports = import_hints(&strings);
    imports.sort();
    imports.dedup();
    let hash_input = format!(
        "{}|{}|{}",
        BinaryFormat::detect(bytes).as_str(),
        strings.len(),
        imports.join(",")
    );
    let prefix = djb2_hex(hash_input.as_bytes());
    FeatureSignature {
        format: BinaryFormat::detect(bytes).as_str().to_string(),
        sha256_prefix: prefix,
        string_count: strings.len() as u32,
        import_hints: imports,
        entropy: shannon_entropy(bytes),
        bytes: bytes.len() as u64,
    }
}

fn djb2_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 5381;
    for b in bytes {
        h = (h.wrapping_mul(33) ^ *b as u64).wrapping_add(5);
    }
    format!("{:016x}", h)
}

const PACKER_MAGICS: [&[u8]; 13] = [
    b"UPX!", b".upx0", b"UE-", b"ASpack", b"ASPack", b"FSG!", b"MPRESS", b"PECompact",
    b"Themida", b"Enigma", b"kkrunch", b".vmp", b"VMProtect",
];

fn contains_sub(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn scan_packer_magics(bytes: &[u8]) -> Option<String> {
    let scan = &bytes[..bytes.len().min(1 << 20)];
    for m in PACKER_MAGICS.iter() {
        if contains_sub(scan, m) {
            return Some(String::from_utf8_lossy(m).to_string());
        }
    }
    None
}

fn score_section_table(dec: &[u8], nsec: usize) -> f64 {
    let mut score = 0f64;
    for s in 0..nsec {
        let base = s * 40;
        if base + 40 > dec.len() {
            break;
        }
        let name = &dec[base..base + 8];
        
        
        if name[0] == 0x2e {
            score += 100.0;
        }
        let mut printable = 0u32;
        for c in name {
            if *c == 0 || (*c >= 0x20 && *c <= 0x7e) {
                printable += 1;
            }
        }
        if printable == 8 {
            score += 40.0;
        }
        let vsize = u32::from_le_bytes([dec[base + 8], dec[base + 9], dec[base + 10], dec[base + 11]]);
        let rsize = u32::from_le_bytes([dec[base + 16], dec[base + 17], dec[base + 18], dec[base + 19]]);
        for &v in [vsize, rsize].iter() {
            if (v as u64) < 0x1000_0000 {
                score += 10.0;
            } else {
                score -= 40.0;
            }
        }
    }
    score
}

fn xor_byte(key: u16, i: usize) -> u8 {
    let k0 = (key & 0xff) as u8;
    let k1 = (key >> 8) as u8;
    if i % 2 == 0 {
        k0
    } else {
        k1
    }
}

fn find_xor_key(table: &[u8], nsec: usize) -> Option<(u16, String)> {
    let base = score_section_table(table, nsec);
    let clean_floor = 140.0 * nsec.max(1) as f64;
    if base >= clean_floor {
        return None;
    }
    let mut best = (base, 0u16);
    let mut dec = vec![0u8; table.len()];
    for k in 1u16..=255 {
        for i in 0..table.len() {
            dec[i] = table[i] ^ k as u8;
        }
        let s = score_section_table(&dec, nsec);
        if s > best.0 {
            best = (s, k);
        }
    }
    if table.len() <= 4096 {
        for key in 256u16..=0xffff {
            if key & 0xff == 0 {
                continue;
            }
            for i in 0..table.len() {
                dec[i] = table[i] ^ xor_byte(key, i);
            }
            let s = score_section_table(&dec, nsec);
            if s > best.0 {
                best = (s, key);
            }
        }
    }
    if best.1 != 0 && best.0 >= clean_floor && best.0 >= base + 80.0 {
        let kind = if best.1 < 256 { "1" } else { "2" };
        Some((best.1, kind.to_string()))
    } else {
        None
    }
}

pub fn unpack(bytes: &[u8], sections: &[Section]) -> UnpackReport {
    let mut notes: Vec<String> = Vec::new();
    let mut recovered: Vec<Section> = Vec::new();
    let mut recovered_imports: Vec<String> = Vec::new();
    let packer = scan_packer_magics(bytes);
    let format = BinaryFormat::detect(bytes);

    let mut xor_key: Option<u8> = None;
    let mut xor_region: Option<String> = None;
    let empty_ratio = if sections.is_empty() {
        0.0
    } else {
        sections
            .iter()
            .filter(|s| s.name.is_empty() || s.size == 0)
            .count() as f64
            / sections.len() as f64
    };
    let mut packed = packer.is_some() || empty_ratio > 0.5;

    if format == BinaryFormat::Pe {
        let pe_off = read_u32_at(bytes, 0x3c) as usize;
        if bytes.get(pe_off.saturating_add(4)).is_some()
            && &bytes[pe_off..(pe_off + 4)] == b"PE\0\0"
        {
            let nsec_raw = read_u16_at(bytes, pe_off + 6) as usize;
            let opt_hdr = pe_off + 24;
            let sec_hdr = opt_hdr + read_u16_at(bytes, opt_hdr) as usize;
            let nsec = nsec_raw.min(32);
            let table_end = (sec_hdr + nsec * 40).min(bytes.len());
            if nsec > 0 && sec_hdr < table_end {
                let table = &bytes[sec_hdr..table_end];
                if let Some((key, kind)) = find_xor_key(table, nsec) {
                    let mut dec = vec![0u8; table.len()];
                    for i in 0..table.len() {
                        let mask = if key < 256 {
                            (key & 0xff) as u8
                        } else {
                            xor_byte(key, i)
                        };
                        dec[i] = table[i] ^ mask;
                    }
                    for s in 0..nsec {
                        let base = s * 40;
                        if base + 40 > dec.len() {
                            break;
                        }
                        let name: String = dec[base..base + 8]
                            .iter()
                            .take_while(|&&b| b != 0)
                            .map(|b| *b as char)
                            .collect();
                        recovered.push(Section {
                            name: name.trim_end().to_string(),
                            offset: u32::from_le_bytes([
                                dec[base + 20],
                                dec[base + 21],
                                dec[base + 22],
                                dec[base + 23],
                            ]) as u64,
                            size: u32::from_le_bytes([
                                dec[base + 8],
                                dec[base + 9],
                                dec[base + 10],
                                dec[base + 11],
                            ]) as u64,
                            executable: u32::from_le_bytes([
                                dec[base + 36],
                                dec[base + 37],
                                dec[base + 38],
                                dec[base + 39],
                            ]) & 0x2000_0000
                                != 0,
                        });
                    }
                    let dec_strs = extract_strings(&dec, 6);
                    let mut hints = import_hints(&dec_strs);
                    hints.sort();
                    hints.dedup();
                    recovered_imports = hints;
                    packed = true;
                    if key < 256 {
                        xor_key = Some(key as u8);
                    }
                    xor_region = Some(format!("section_table ({}-byte key 0x{key:04x})", kind));
                    notes.push(format!(
                        "xor key 0x{key:04x} ({kind}-byte) recovers the PE section table: {} sections readable, {} import hints",
                        recovered.len(),
                        recovered_imports.len()
                    ));
                } else {
                    let readable = sections
                        .iter()
                        .filter(|s| !s.name.is_empty() && s.size > 0)
                        .count();
                    if readable < sections.len().saturating_sub(1) && nsec_raw > 1 {
                        notes.push(
                            "PE section table not readable and no 1/2-byte xor key recovers it; multi-key or runtime decryption suspected"
                                .to_string(),
                        );
                    }
                }
            }
        }
    }
    if let Some(p) = &packer {
        notes.push(format!("packer magic \"{p}\" present in file"));
    }

    let mut windows = Vec::new();
    let min_win = 4096usize;
    let win = min_win.max(bytes.len() / 2048);
    if bytes.len() >= win {
        let mut off = 0usize;
        while off + win <= bytes.len() {
            let e = shannon_entropy(&bytes[off..off + win]);
            windows.push(EntropyWindow {
                offset: off as u64,
                entropy: e,
                packed: e > 7.4,
            });
            off += win;
        }
        let high = windows.iter().filter(|w| w.packed).count();
        if high as f64 / windows.len() as f64 > 0.5 {
            packed = true;
            notes.push(format!(
                "{high}/{} windows ({}KB each) are high-entropy (>7.4 bits/byte) = encrypted/packed regions",
                windows.len(),
                win / 1024
            ));
        }
    }

    UnpackReport {
        packed,
        packer,
        xor_key,
        xor_region,
        recovered_sections: recovered,
        recovered_imports,
        entropy_windows: windows,
        notes,
    }
}

pub fn analyze(bytes: &[u8], code_offset: Option<u64>, code_size: Option<u64>) -> ReverseReport {
    let format = BinaryFormat::detect(bytes);
    let sections = detect_sections(bytes, format);
    let strings = extract_strings(bytes, 4);
    let signature = fingerprint(bytes);

    let start = code_offset.unwrap_or(0);
    let end = code_size.map(|s| start + s as u64).unwrap_or(bytes.len() as u64);
    let full = &bytes[(start as usize).min(bytes.len())..(end as usize).min(bytes.len())];
    const DISASM_CAP: usize = 2000;
    let code = &full[..full.len().min(DISASM_CAP)];
    let disassembly = disassemble_x86(code, start);
    let blocks = build_blocks(&disassembly, start);
    let pseudocode = to_pseudocode(&blocks, &disassembly);
    let unknown_features = capture_unknown(bytes, &strings, &signature, &blocks);
    let unpack = unpack(bytes, &sections);
    let dyn_unpack = crate::unpacker::dyn_unpack_gated(bytes);

    ReverseReport {
        format,
        bytes: bytes.len() as u64,
        sections,
        strings,
        signature,
        disassembly,
        blocks,
        pseudocode,
        unknown_features,
        unpack,
        dyn_unpack,
    }
}

fn detect_sections(bytes: &[u8], format: BinaryFormat) -> Vec<Section> {
    let mut out = Vec::new();
    match format {
        BinaryFormat::Pe => {
            let pe_off = read_u32_at(bytes, 0x3c) as usize;
            if bytes.get(pe_off.saturating_add(4)).is_some()
                && &bytes[pe_off..(pe_off + 4)] == b"PE\0\0"
            {
                let nsec = read_u16_at(bytes, pe_off + 6) as usize;
                let opt_hdr = pe_off + 24;
                let sec_hdr = opt_hdr + read_u16_at(bytes, opt_hdr) as usize;
                let mut off = sec_hdr;
                for _ in 0..nsec {
                    if off + 40 > bytes.len() {
                        break;
                    }
                    let vsz = read_u32_at(bytes, off + 8) as u64;
                    let chars = read_u32_at(bytes, off + 36);
                    let name: String = bytes[off..(off + 8)]
                        .iter()
                        .take_while(|&&b| b != 0)
                        .map(|&b| b as char)
                        .collect();
                    out.push(Section {
                        name: name.trim_end().to_string(),
                        offset: read_u32_at(bytes, off + 20) as u64,
                        size: vsz,
                        executable: chars & 0x2000_0000 != 0,
                    });
                    off += 40;
                }
            }
        }
        BinaryFormat::Elf => {
            let nsec = read_u16_at(bytes, 46) as usize;
            let sec_off = read_u32_at(bytes, 32) as usize;
            let mut off = sec_off;
            for _ in 0..nsec {
                let name_off = read_u32_at(bytes, off) as usize;
                let flags = read_u32_at(bytes, off + 2);
                let name = read_cstr(bytes, 46 + name_off.max(0));
                out.push(Section {
                    name,
                    offset: read_u64_at(bytes, off + 4),
                    size: read_u64_at(bytes, off + 12),
                    executable: flags & 0x4 != 0,
                });
                off += 64;
            }
        }
        _ => {}
    }
    out
}

fn read_u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b.get(at).copied().unwrap_or(0), b.get(at + 1).copied().unwrap_or(0)])
}

fn read_u32_at(b: &[u8], at: usize) -> u32 {
    let i = at;
    u32::from_le_bytes([
        b.get(i).copied().unwrap_or(0),
        b.get(i + 1).copied().unwrap_or(0),
        b.get(i + 2).copied().unwrap_or(0),
        b.get(i + 3).copied().unwrap_or(0),
    ])
}

fn read_u64_at(b: &[u8], at: usize) -> u64 {
    let i = at;
    u64::from_le_bytes([
        b.get(i).copied().unwrap_or(0),
        b.get(i + 1).copied().unwrap_or(0),
        b.get(i + 2).copied().unwrap_or(0),
        b.get(i + 3).copied().unwrap_or(0),
        b.get(i + 4).copied().unwrap_or(0),
        b.get(i + 5).copied().unwrap_or(0),
        b.get(i + 6).copied().unwrap_or(0),
        b.get(i + 7).copied().unwrap_or(0),
    ])
}

fn read_cstr(b: &[u8], at: usize) -> String {
    b.iter()
        .skip(at)
        .take_while(|&&x| x != 0)
        .map(|&x| x as char)
        .collect::<String>()
}

pub fn disassemble_x86(code: &[u8], base: u64) -> Vec<DisasmLine> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < code.len() {
        let (mnemonic, operands, next, is_branch, target) = decode(code, i, base);
        let off = base + i as u64;
        out.push(DisasmLine {
            offset: off,
            mnemonic,
            operands,
            is_branch,
            target,
        });
        i = next;
    }
    out
}

fn decode(code: &[u8], i: usize, base: u64) -> (String, String, usize, bool, Option<u64>) {
    let op = code[i];
    match op {
        0x90 => ("nop".into(), String::new(), i + 1, false, None),
        0xc3 => ("ret".into(), String::new(), i + 1, false, None),
        0xcc => ("int3".into(), String::new(), i + 1, false, None),
        0xc9 => ("leave".into(), String::new(), i + 1, false, None),
        0xb0..=0xbf => {
            let reg = reg_name((op - 0xb0) % 8);
            let imm = read_u32_at(code, i + 1);
            (
                "mov".into(),
                format!("{reg}, 0x{imm:x}"),
                i + 5,
                false,
                None,
            )
        }
        0x31 => {
            let m = modrm(code, i + 1);
            ("xor".into(), format!("{} ({}), {}", m, reg_name(m), reg_name(m)), i + 2, false, None)
        }
        0x83 => {
            let m = modrm(code, i + 1);
            let imm = code[i + 2] as u32;
            match m & 7 {
                0 => ("add".into(), format!("b {}, 0x{imm:x}", reg_name(m & 7)), i + 3, false, None),
                1 => ("or".into(), format!("b {}, 0x{imm:x}", reg_name(m & 7)), i + 3, false, None),
                4 => ("cmp".into(), format!("b {}, 0x{imm:x}", reg_name(m & 7)), i + 3, false, None),
                _ => ("sub".into(), format!("b {}, 0x{imm:x}", reg_name(m & 7)), i + 3, false, None),
            }
        }
        0xe8 => {
            let rel = read_u32_at(code, i + 1) as u64;
            let target = base + (i + 5) as u64 + rel;
            (
                "call".into(),
                format!("0x{target:x}"),
                i + 5,
                true,
                Some(target),
            )
        }
        0xe9 => {
            let rel = read_u32_at(code, i + 1) as u64;
            let target = base + (i + 5) as u64 + rel;
            ("jmp".into(), format!("0x{target:x}"), i + 5, true, Some(target))
        }
        0x74 => {
            let rel = code[i + 1] as i8 as i32 as u32;
            let target = base + (i + 2) as u64 + rel as u64;
            ("je".into(), format!("0x{target:x}"), i + 2, true, Some(target))
        }
        0x75 => {
            let rel = code[i + 1] as i8 as i32 as u32;
            let target = base + (i + 2) as u64 + rel as u64;
            ("jne".into(), format!("0x{target:x}"), i + 2, true, Some(target))
        }
        0x0f => {
            let op2 = code.get(i + 1).copied().unwrap_or(0);
            match op2 {
                0x84 => {
                    let rel = read_u32_at(code, i + 2) as u64;
                    let target = base + (i + 6) as u64 + rel;
                    ("je".into(), format!("0x{target:x}"), i + 6, true, Some(target))
                }
                0x85 => {
                    let rel = read_u32_at(code, i + 2) as u64;
                    let target = base + (i + 6) as u64 + rel;
                    ("jne".into(), format!("0x{target:x}"), i + 6, true, Some(target))
                }
                0x2e => {
                    (
                        "ncl".into(),
                        String::new(),
                        i + 2,
                        false,
                        None,
                    )
                }
                _ => (".unknown".into(), format!("0x{op2:02x}"), i + 2, false, None),
            }
        }
        0x50..=0x57 => (
            "push".into(),
            reg_name(op - 0x50).to_string(),
            i + 1,
            false,
            None,
        ),
        0x58..=0x5f => (
            "pop".into(),
            reg_name(op - 0x58).to_string(),
            i + 1,
            false,
            None),
        0x73 => {
            let rel = code[i + 1] as i8 as i32 as u32;
            let target = base + (i + 2) as u64 + rel as u64;
            ("jrcz".into(), format!("0x{target:x}"), i + 2, true, Some(target))
        }
        0x76 => {
            let rel = code[i + 1] as i8 as i32 as u32;
            let target = base + (i + 2) as u64 + rel as u64;
            ("jnae".into(), format!("0x{target:x}"), i + 2, true, Some(target))
        }
        0x80 => {
            let m = modrm(code, i + 1);
            (
                "add".into(),
                format!("b {}, 0x{}", reg_name(m & 7), code[i + 2]),
                i + 3,
                false,
                None,
            )
        }
        _ => (
            ".byte".into(),
            format!("0x{op:02x}"),
            i + 1,
            false,
            None,
        ),
    }
}

fn modrm(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn reg_name(r: u8) -> &'static str {
    match r {
        0 => "eax",
        1 => "ecx",
        2 => "edx",
        3 => "ebx",
        4 => "esp",
        5 => "ebp",
        6 => "esi",
        7 => "edi",
        _ => "?",
    }
}

pub fn build_blocks(lines: &[DisasmLine], base: u64) -> Vec<BasicBlock> {
    if lines.is_empty() {
        return Vec::new();
    }
    let leaders: std::collections::BTreeSet<u64> = {
        let mut l = std::collections::BTreeSet::new();
        l.insert(base);
        for (idx, ln) in lines.iter().enumerate() {
            if ln.is_branch {
                let fall = if idx + 1 < lines.len() {
                    lines[idx + 1].offset
                } else {
                    0
                };
                if fall != 0 {
                    l.insert(fall);
                }
                if let Some(t) = ln.target {
                    if t >= base {
                        l.insert(t);
                    }
                }
            }
            if ln.is_branch && idx + 1 < lines.len() {
                l.insert(lines[idx + 1].offset);
            }
        }
        l
    };

    let mut starts: Vec<u64> = leaders.into_iter().collect();
    starts.dedup();
    let last_end = lines.last().map(|l| l.offset + 1).unwrap_or(starts.first().copied().unwrap_or(0) + 1);
    let mut blocks: Vec<BasicBlock> = Vec::with_capacity(starts.len());
    let mut bi = 0usize;
    let mut cur = 0usize;
    while cur < starts.len() {
        let s = starts.get(cur).copied().unwrap_or(lines[cur].offset);
        let end = starts.get(cur + 1).copied().unwrap_or(last_end);
        let mut successors: Vec<u64> = Vec::new();
        while bi < lines.len() && lines[bi].offset < end {
            let ln = &lines[bi];
            if ln.is_branch {
                if let Some(t) = ln.target {
                    if t >= s && t < end {
                        successors.push(t);
                    }
                }
                let fall = ln.offset + 1;
                if fall < end {
                    successors.push(fall);
                }
            }
            bi += 1;
        }
        successors.sort();
        successors.dedup();
        blocks.push(BasicBlock {
            start: s,
            end,
            successors,
        });
        cur += 1;
    }
    blocks
}

pub fn to_pseudocode(blocks: &[BasicBlock], lines: &[DisasmLine]) -> String {
    let mut out = String::from("[ Pry reverse pseudocode ]\n");
    let cap = 4096usize;
    let mut bi = 0usize;
    for b in blocks.iter().take(cap) {
        out.push_str(&format!("block_0x{:x}: ; [\n", b.start));
        while bi < lines.len() && lines[bi].offset < b.end {
            let ln = &lines[bi];
            out.push_str(&format!("    {} {}\n", ln.mnemonic, ln.operands));
            bi += 1;
            if out.len() > 1 << 20 {
                out.push_str("    ... truncated ...\n\n");
                return out;
            }
        }
        let succ: Vec<String> = b.successors.iter().map(|s| format!("0x{:x}", s)).collect();
        out.push_str(&format!("    -> {}\n\n", succ.join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pe_magic() {
        let mut b = vec![0u8; 64];
        b[0] = 0x4d;
        b[1] = 0x5a;
        assert_eq!(BinaryFormat::detect(&b), BinaryFormat::Pe);
    }

    fn readable_section_entry(name: &str, vsize: u32, rsize: u32, ralign: u32) -> [u8; 40] {
        let mut e = [0u8; 40];
        for (i, c) in name.bytes().take(8).enumerate() {
            e[i] = c;
        }
        e[8..12].copy_from_slice(&vsize.to_le_bytes());
        e[12..16].copy_from_slice(&rsize.to_le_bytes());
        e[36..40].copy_from_slice(&ralign.to_le_bytes());
        e
    }

    #[test]
    fn recovers_one_byte_xor_section_table() {
        let text = readable_section_entry(".text", 0x4000, 0x4100, 0x1000);
        let data = readable_section_entry(".data", 0x1000, 0x1000, 0x1000);
        let rsrc = readable_section_entry(".rsrc", 0x2000, 0x2000, 0x1000);
        let clean = [text, data, rsrc].concat();
        const KEY: u8 = 0x5a;
        let enc: Vec<u8> = clean.iter().map(|b| b ^ KEY).collect();
        let (key, kind) = find_xor_key(&enc, 3).expect("key found");
        assert_eq!(key as u8, KEY);
        assert_eq!(kind, "1");
        let dec: Vec<u8> = enc.iter().map(|b| b ^ KEY).collect();
        assert_eq!(&dec[0..8], &text[0..8]);
    }

    #[test]
    fn unpack_flags_packed_blob() {
        let mut blob = [0u8; 8192];
        for i in 0..blob.len() {
            blob[i] = (i * 31 + 7) as u8;
        }
        let rep = unpack(&blob, &[]);
        assert!(rep.packed, "high-entropy windows should flag packed");
        assert!(!rep.entropy_windows.is_empty());
        assert!(rep.entropy_windows.iter().any(|w| w.packed));
    }

    #[test]
    fn unpack_clean_pe_not_flagged() {
        let mut b = vec![0u8; 64];
        b[0] = 0x4d;
        b[1] = 0x5a;
        let rep = unpack(&b, &[Section {
            name: "MZ".into(),
            offset: 0,
            size: 64,
            executable: false,
        }]);
        assert_eq!(rep.packer, None);
        assert_eq!(rep.recovered_imports.len(), 0);
    }

    #[test]
    fn extracts_minimal_strings() {
        let data = b"hello world\x00secret\x00abc";
        let hits = extract_strings(data, 4);
        assert!(hits.iter().any(|h| h.value.contains("hello world")));
        assert!(hits.iter().any(|h| h.value.contains("secret")));
    }

    #[test]
    fn decodes_simple_mov_ret() {
        let code = [0xb8u8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        let lines = disassemble_x86(&code, 0x1000);
        assert_eq!(lines[0].mnemonic, "mov");
        assert_eq!(lines.last().unwrap().mnemonic, "ret");
        assert_eq!(lines[0].operands, "eax, 0x1");
    }

    #[test]
    fn branches_yield_blocks() {
        let code = [0x90u8, 0x74, 0x02, 0x90, 0x90, 0xc3];
        let lines = disassemble_x86(&code, 0);
        let blocks = build_blocks(&lines, 0);
        assert!(!blocks.is_empty());
    }

    #[test]
    fn fingerprint_has_prefix_and_entropy() {
        let data: Vec<u8> = (0..=255u8).flat_map(|i| vec![i, i]).collect();
        let sig = fingerprint(&data);
        assert_eq!(sig.sha256_prefix.len(), 16);
        assert!(sig.entropy > 0.0);
    }

    #[test]
    fn full_analyze_produces_report() {
        let mut data: Vec<u8> = vec![0x4d, 0x5a];
        data.extend((1..=255u8).flat_map(|i| vec![i, i]));
        let rep = analyze(&data, Some(2), Some(data.len() as u64 - 2));
        assert!(!rep.pseudocode.is_empty());
        assert_eq!(rep.format, BinaryFormat::Pe);
    }

    #[test]
    fn import_hint_detection() {
        let hits = extract_strings(b"CreateRemoteThread\x00mumble", 4);
        let hints = import_hints(&hits);
        assert!(hints.iter().any(|h| h.contains("CreateRemoteThread")));
    }
}


