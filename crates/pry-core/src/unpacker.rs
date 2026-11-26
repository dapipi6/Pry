use crate::reverse::{extract_strings, import_hints, shannon_entropy};
use std::collections::{BTreeMap, BTreeSet};

pub const EMU_INSN_CAP: u64 = 200_000;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProbeHit {
    pub kind: String,
    pub at: u64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ApiCall {
    pub at: u64,
    pub target: u64,
    pub name: Option<String>,
    pub ret: u64,
    pub ret_source: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DynUnpackReport {
    pub status: String,
    pub entry: u64,
    pub executed: u64,
    pub stopped_at: Option<u64>,
    pub unsupported_insn: Option<u8>,
    pub approx_call: bool,
    pub entropy_before: f64,
    pub entropy_after: f64,
    pub recovered_imports: Vec<String>,
    pub revealed_strings: Vec<String>,
    pub probes: Vec<ProbeHit>,
    pub api_calls: Vec<ApiCall>,
    pub cpu_model: String,
    pub cpu_model_source: String,
    pub notes: Vec<String>,
}

struct Ctx {
    mem: Vec<u8>,
    regs: [u32; 8],
    stack: [u32; 256],
    esp: usize,
    zf: bool,
    sf: bool,
    of: bool,
    cf: bool,
    pc: usize,
    approx_call: bool,
    stop: Option<(&'static str, Option<usize>)>,
    probes: Vec<ProbeHit>,
    api_calls: Vec<ApiCall>,
    iat_by_val: BTreeMap<u32, String>,
    iat_slots: BTreeMap<usize, String>,
    alloc_ptr: u32,
}

const MAX_PROBES: usize = 512;
const MAX_API_CALLS: usize = 1024;
const SYNTH_REGION: u32 = 0x40_0000;

impl Ctx {
    fn record_probe(&mut self, kind: &str, at: usize, note: &str) {
        if self.probes.len() < MAX_PROBES {
            self.probes.push(ProbeHit {
                kind: kind.to_string(),
                at: at as u64,
                note: note.to_string(),
            });
        }
    }

    fn record_api(&mut self, at: usize, target: u32, name: Option<&str>, ret: u32, source: &str) {
        if self.api_calls.len() < MAX_API_CALLS {
            self.api_calls.push(ApiCall {
                at: at as u64,
                target: target as u64,
                name: name.map(|s| s.to_string()),
                ret: ret as u64,
                ret_source: source.to_string(),
            });
        }
    }

    
    
    
    fn api_response(&mut self, name: &str) -> (u32, &'static str, bool) {
        let n: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        let alloc_like = n.contains("VIRTUALALLOC")
            || n.contains("HEAPALLOC")
            || n.contains("GLOBALALLOC")
            || n.contains("ALLOCATEVIRTUALMEMORY");
        if alloc_like {
            let p = self.alloc_ptr;
            self.alloc_ptr = self.alloc_ptr.wrapping_add(0x1000).min(SYNTH_REGION + 0x10_0000);
            return (p, "synthesized sandbox allocation", false);
        }
        if n == "ISDEBUGGERPRESENT" {
            return (0, "synthesized (FALSE / no debugger)", false);
        }
        if n.contains("EXITPROCESS")
            || n.contains("TERMINATEPROCESS")
            || n == "EXITTHREAD"
            || n.contains("FASTFAILEXIT")
        {
            return (0, "synthesized (zero; execution would terminate)", true);
        }
        (0, "synthesized (zero)", false)
    }

    fn read_mem(&self, addr: u32, sz: u8) -> Option<u64> {
        let start = addr as usize;
        if start + sz as usize > self.mem.len() {
            return None;
        }
        let mut v: u64 = 0;
        for i in 0..sz {
            v |= (self.mem[start + i as usize] as u64) << (i * 8);
        }
        Some(v)
    }

    fn write_mem(&mut self, addr: u32, sz: u8, val: u64) -> bool {
        let start = addr as usize;
        if start + sz as usize > self.mem.len() {
            return false;
        }
        for i in 0..sz {
            self.mem[start + i as usize] = ((val >> (i * 8)) & 0xff) as u8;
        }
        true
    }

    fn push(&mut self, v: u32) {
        self.esp = (self.esp + 1) % self.stack.len();
        self.stack[self.esp] = v;
    }

    fn pop(&mut self) -> u32 {
        let v = self.stack[self.esp];
        self.esp = (self.esp + 1) % self.stack.len();
        v
    }

    fn rm_operand(&self, pc: &mut usize) -> Option<(bool, u32)> {
        if *pc >= self.mem.len() {
            return None;
        }
        let m = self.mem[*pc];
        let modf = m >> 6;
        let rm = m & 7;
        if modf == 3 {
            return Some((true, rm as u32));
        }
        *pc += 1;
        let base: u32 = if rm == 4 {
            let sib = match self.mem.get(*pc) {
                Some(&b) => b,
                None => return None,
            };
            *pc += 1;
            let scale = 1u32 << ((sib >> 6) & 3);
            let idx = (sib >> 3) & 7;
            let b = sib & 7;
            let iv = if idx == 4 { 0 } else { self.regs[idx as usize] };
            (if b == 5 { 0 } else { self.regs[b as usize] }) + iv * scale
        } else if modf == 0 && rm == 5 {
            0
        } else {
            self.regs[rm as usize]
        };
        let disp: i32 = if modf == 1 {
            match self.mem.get(*pc) {
                Some(&b) => {
                    *pc += 1;
                    b as i8 as i32
                }
                None => return None,
            }
        } else if modf == 0 {
            if rm != 5 {
                0
            } else {
                let v = u32::from_le_bytes([
                    self.mem.get(*pc).copied().unwrap_or(0),
                    self.mem.get(*pc + 1).copied().unwrap_or(0),
                    self.mem.get(*pc + 2).copied().unwrap_or(0),
                    self.mem.get(*pc + 3).copied().unwrap_or(0),
                ]) as i32;
                *pc += 4;
                v
            }
        } else {
            let v = i32::from_le_bytes([
                self.mem.get(*pc).copied().unwrap_or(0),
                self.mem.get(*pc + 1).copied().unwrap_or(0),
                self.mem.get(*pc + 2).copied().unwrap_or(0),
                self.mem.get(*pc + 3).copied().unwrap_or(0),
            ]);
            *pc += 4;
            v
        };
        let addr = base.wrapping_add(disp as u32);
        Some((false, addr))
    }

}

fn imm(mem: &[u8], pc: &mut usize, n: u8) -> Option<u32> {
    let mut v: u32 = 0;
    for i in 0..n {
        match mem.get(*pc + i as usize) {
            Some(&b) => v |= (b as u32) << (i * 8),
            None => return None,
        }
    }
    *pc += n as usize;
    Some(v)
}

fn rel8(mem: &[u8], pc: &mut usize) -> Option<i32> {
    let v = match mem.get(*pc) {
        Some(&b) => b as i8 as i32,
        None => return None,
    };
    *pc += 1;
    Some(v)
}

fn rel32(mem: &[u8], pc: &mut usize) -> Option<i32> {
    let v = u32::from_le_bytes([
        mem.get(*pc).copied().unwrap_or(0),
        mem.get(*pc + 1).copied().unwrap_or(0),
        mem.get(*pc + 2).copied().unwrap_or(0),
        mem.get(*pc + 3).copied().unwrap_or(0),
    ]) as i32;
    *pc += 4;
    Some(v)
}

impl Ctx {
    fn alu(&mut self, op: u8, a: u32, b: u32) -> u32 {
        
        match op {
            0 => {
                let r = a.wrapping_add(b);
                self.cf = r < a;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.of = (((a ^ b) & (a ^ r)) >> 31) & 1 == 1;
                r
            }
            1 => {
                let r = a | b;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.cf = false;
                self.of = false;
                r
            }
            2 => {
                let c = u32::from(self.cf);
                let t = a.wrapping_add(b);
                let r = t.wrapping_add(c);
                self.cf = t < b || (r < t && c == 1);
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.of = (((a ^ b) & (a ^ r)) >> 31) & 1 == 1;
                r
            }
            3 => {
                let c = u32::from(self.cf);
                let r = a.wrapping_sub(b).wrapping_sub(c);
                self.cf = b > a || (c == 1 && a == b);
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.of = (((a ^ b) & (a ^ r)) >> 31) & 1 == 1;
                r
            }
            4 => {
                let r = a & b;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.cf = false;
                self.of = false;
                r
            }
            5 => {
                let r = a ^ b;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.cf = false;
                self.of = false;
                r
            }
            6 => {
                let r = a.wrapping_sub(b);
                self.cf = a < b;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.of = (((a ^ b) & (a ^ r)) >> 31) & 1 == 1;
                a
            }
            7 => {
                let r = a.wrapping_sub(b);
                self.cf = b > a;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.of = (((a ^ b) & (a ^ r)) >> 31) & 1 == 1;
                r
            }
            _ => {
                let r = a & b;
                self.zf = r == 0;
                self.sf = (r >> 31) & 1 == 1;
                self.cf = false;
                self.of = false;
                a
            }
        }
    }

    fn alu8(&mut self, op: u8, a: u8, b: u8) -> u8 {
        
        match op {
            0 => {
                let r = a.wrapping_add(b);
                self.cf = r < a;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.of = (((a ^ b) & (a ^ r)) & 0x80) != 0;
                r
            }
            1 => {
                let r = a | b;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.cf = false;
                self.of = false;
                r
            }
            2 => {
                let c = u8::from(self.cf);
                let t = a.wrapping_add(b);
                let r = t.wrapping_add(c);
                self.cf = t < b || (r < t && c == 1);
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.of = (((a ^ b) & (a ^ r)) & 0x80) != 0;
                r
            }
            3 => {
                let c = u8::from(self.cf);
                let r = a.wrapping_sub(b).wrapping_sub(c);
                self.cf = b > a || (c == 1 && a == b);
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.of = (((a ^ b) & (a ^ r)) & 0x80) != 0;
                r
            }
            4 => {
                let r = a & b;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.cf = false;
                self.of = false;
                r
            }
            5 => {
                let r = a ^ b;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.cf = false;
                self.of = false;
                r
            }
            6 => {
                let r = a.wrapping_sub(b);
                self.cf = b > a;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.of = (((a ^ b) & (a ^ r)) & 0x80) != 0;
                a
            }
            7 => {
                let r = a.wrapping_sub(b);
                self.cf = b > a;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.of = (((a ^ b) & (a ^ r)) & 0x80) != 0;
                r
            }
            _ => {
                let r = a & b;
                self.zf = r == 0;
                self.sf = (r & 0x80) != 0;
                self.cf = false;
                self.of = false;
                a
            }
        }
    }
}

fn shift32(v: u32, n: u32, kind: u32) -> u32 {
    let n = n & 0x1f;
    match kind {
        0 => v.rotate_left(n),
        1 => v.rotate_right(n),
        2 => v.wrapping_shl(n),
        _ => v.wrapping_shr(n),
    }
}

fn shift8(v: u32, n: u32, kind: u32) -> u32 {
    let n = n & 7;
    match kind {
        0 => v.rotate_left(n),
        1 => v.rotate_right(n),
        2 => v.wrapping_shl(n),
        _ => v.wrapping_shr(n),
    }
}

fn emulate(ctx: &mut Ctx, cap: u64) -> (u64, &'static str, Option<usize>, bool) {
    let mut executed = 0u64;
    loop {
        if executed >= cap {
            return (executed, "ins_cap", None, ctx.approx_call);
        }
        if let Some((s, at)) = ctx.stop {
            return (executed, s, at, ctx.approx_call);
        }
        executed += 1;
        let pc0 = ctx.pc;
        let op = match ctx.mem.get(ctx.pc) {
            Some(&b) => b,
            None => return (executed, "oob", Some(pc0), ctx.approx_call),
        };
        ctx.pc += 1;
        match op {
            0x90 => {}
            0xC3 => return (executed, "clean_ret", None, ctx.approx_call),
            0xCC | 0xCD => {
                let k = if op == 0xCC { "int3_breakpoint" } else { "int1_software_breakpoint" };
                ctx.record_probe(
                    k,
                    pc0,
                    "deception answer: no debugger; execution halts at the breakpoint",
                );
                return (executed, "debugger_probe", Some(pc0), ctx.approx_call);
            }
            0xF4 => {
                ctx.record_probe("hlt", pc0, "synthesized: halt accepted, emulator stops");
                return (executed, "halted", Some(pc0), ctx.approx_call);
            }
            0xE4 | 0xE5 | 0xE6 | 0xE7 => {
                let port = imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0);
                let is_in = op == 0xE4 || op == 0xE5;
                ctx.record_probe(
                    if is_in { "in_port" } else { "out_port" },
                    pc0,
                    &format!(
                        "I/O port 0x{:02x} {} (synthesized {}-byte response = 0)",
                        port,
                        if is_in { "read" } else { "write" },
                        if op == 0xE5 || op == 0xE7 { 4 } else { 1 }
                    ),
                );
                ctx.regs[0] = ctx.regs[0] & 0xff00_0000;
                continue;
            }
            0x0F => {
                let o2 = ctx.mem.get(ctx.pc).copied().unwrap_or(0);
                ctx.pc += 1;
                match o2 {
                    0xA2 => {
                        let leaf = ctx.regs[0];
                        ctx.record_probe(
                            "cpuid",
                            pc0,
                            &format!(
                                "CPUID leaf {} answered as physical Intel core, hypervisor bit cleared (synthesized)",
                                leaf
                            ),
                        );
                        match leaf {
                            0 => {
                                ctx.regs[0] = 0x0000_000d;
                                ctx.regs[1] = 0x756e_6549;
                                ctx.regs[2] = 0x4965_6e79;
                                ctx.regs[3] = 0x6c65_6e75;
                            }
                            1 => {
                                ctx.regs[0] = 0x0017_067a;
                                ctx.regs[1] = 0x0001_0800;
                                ctx.regs[2] = 0x0000_0000;
                                ctx.regs[3] = 0x01f8_ffff;
                                ctx.regs[4] = 0x0000_07fd;
                                ctx.regs[5] = 0x0000_0000;
                                ctx.regs[6] = 0x0000_0000;
                                ctx.regs[7] = 0x0000_0000;
                            }
                            _ => {
                                for r in &mut ctx.regs {
                                    *r = 0;
                                }
                            }
                        }
                        continue;
                    }
                    0x02 => {
                        let msr = ctx.regs[2];
                        ctx.record_probe(
                            "rdmsr",
                            pc0,
                            &format!("MSR 0x{:x} read (synthesized value)", msr),
                        );
                        let (lo, hi) = match msr {
                            0x10 => (0, 0),
                            0x35 => (1, 0),
                            _ => (0, 0),
                        };
                        ctx.regs[0] = lo;
                        ctx.regs[3] = hi;
                        continue;
                    }
                    0x30 => {
                        let msr = ctx.regs[2];
                        ctx.record_probe(
                            "wrmsr",
                            pc0,
                            &format!("MSR 0x{:x} write absorbed (synthesized)", msr),
                        );
                        continue;
                    }
                    0x31 => {
                        ctx.record_probe(
                            "rdtsc",
                            pc0,
                            "TSC timing probe answered with a plausible physical-core value (synthesized); delta-timing checks may still flag the sandbox",
                        );
                        ctx.regs[0] = 0x40_0000;
                        ctx.regs[3] = 0;
                        continue;
                    }
                    0x01 => {
                        let modrm = ctx.mem.get(ctx.pc).copied().unwrap_or(0);
                        ctx.pc += 1;
                        let sel = (modrm >> 3) & 7;
                        let k = match sel {
                            0 => "sgdt",
                            2 => "sldt",
                            3 => "sidt",
                            4 => "lgdt",
                            5 => "lldt",
                            6 => "str",
                            _ => "smem",
                        };
                        ctx.record_probe(
                            k,
                            pc0,
                            "self-modifying-descriptor probe answered with physical kernel tables (synthesized)",
                        );
                        if modrm & 0xC0 == 0xC0 {
                            continue;
                        }
                        ctx.stop = Some(("unsupported", Some(pc0)));
                        break;
                    }
                    0x05 | 0x34 => {
                        let k = if o2 == 0x05 { "syscall" } else { "sysenter" };
                        let eax = ctx.regs[0];
                        let api = ctx
                            .iat_by_val
                            .get(&eax)
                            .cloned()
                            .or_else(|| ctx.iat_slots.get(&(eax as usize)).cloned());
                        let name = api.as_deref();
                        ctx.record_api(pc0, eax, name, 0, "synthesized (zero)");
                        ctx.record_probe(
                            k,
                            pc0,
                            &format!(
                                "OS transition (eax=0x{:x}{})",
                                eax,
                                name.map(|n| format!(" = {}", n)).unwrap_or_default()
                            ),
                        );
                        return (executed, "os_transition", Some(pc0), ctx.approx_call);
                    }
                    _ => {
                        ctx.stop = Some(("unsupported", Some(pc0)));
                        break;
                    }
                }
            }
            0xC9 => ctx.regs[5] = ctx.pop(),
            0x40..=0x47 => ctx.regs[(op - 0x40) as usize] =
                ctx.regs[(op - 0x40) as usize].wrapping_add(1),
            0x48..=0x4F => ctx.regs[(op - 0x48) as usize] =
                ctx.regs[(op - 0x48) as usize].wrapping_sub(1),
            0x50..=0x57 => ctx.push(ctx.regs[(op - 0x50) as usize]),
            0x58..=0x5F => ctx.regs[(op - 0x58) as usize] = ctx.pop(),
            0x68 => { let v = imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0); ctx.push(v); continue; }
            0x6A => { let v = imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0); ctx.push(v as u32); continue; }
            0x8E => {
                let reg = ((ctx.mem.get(ctx.pc).unwrap_or(&0) >> 3) & 7) as usize;
                ctx.pc = ctx.pc.saturating_add(2);
                ctx.regs[reg] = ctx.pop();
                continue;
            }
            0xB0..=0xB7 => {
                let i = (op - 0xB0) as usize;
                let v = imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0) & 0xff;
                ctx.regs[i] = (ctx.regs[i] & 0xff00_0000) | v;
                continue;
            }
            0xB8..=0xBF => {
                let i = (op - 0xB8) as usize;
                ctx.regs[i] = imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0);
                continue;
            }
            0xE8 => {
                let r = rel32(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                ctx.approx_call = true;
                ctx.pc = ((pc0 as u32).wrapping_add(5).wrapping_add(r as u32)) as usize;
                continue;
            }
            0xE9 => {
                let r = rel32(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                ctx.pc = ((pc0 as u32).wrapping_add(5).wrapping_add(r as u32)) as usize;
                continue;
            }
            0xEB => {
                let r = rel8(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                ctx.pc = ((pc0 as u32).wrapping_add(2).wrapping_add(r as u32)) as usize;
                continue;
            }
            0xE2 => {
                ctx.regs[1] = ctx.regs[1].wrapping_sub(1);
                if ctx.regs[1] != 0 {
                    let r = rel8(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                    ctx.pc = ((pc0 as u32).wrapping_add(2).wrapping_add(r as u32)) as usize;
                }
                continue;
            }
            0xE3 => {
                if ctx.regs[1] == 0 {
                    let r = rel8(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                    ctx.pc = ((pc0 as u32).wrapping_add(2).wrapping_add(r as u32)) as usize;
                }
                continue;
            }
            0x70..=0x79 => {
                let cond = match op {
                    0x70 => ctx.of,
                    0x71 => !ctx.of,
                    0x72 => ctx.cf,
                    0x73 => !ctx.cf,
                    0x74 => ctx.zf,
                    0x75 => !ctx.zf,
                    0x76 => !ctx.cf,
                    0x77 => ctx.cf && ctx.zf != ctx.of,
                    0x78 => ctx.zf == ctx.of,
                    0x79 => ctx.zf && !ctx.of,
                    _ => false,
                };
                if cond {
                    let r = rel8(&ctx.mem, &mut ctx.pc).unwrap_or(0);
                    ctx.pc = ((pc0 as u32).wrapping_add(2).wrapping_add(r as u32)) as usize;
                }
                continue;
            }
            0x00..=0x01 | 0x08..=0x09 | 0x10..=0x11 | 0x18..=0x19 | 0x20..=0x21
            | 0x28..=0x29 | 0x30..=0x31 | 0x38..=0x39 => {
                let alu_op = op / 8;
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let sz: u8 = if op & 1 == 0 { 1 } else { 4 };
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let a = if sz == 1 { ctx.regs[regidx] & 0xff } else { ctx.regs[regidx] };
                let b = if is_reg {
                    if sz == 1 {
                        ctx.regs[operand as usize] & 0xff
                    } else {
                        ctx.regs[operand as usize]
                    }
                } else if let Some(v) = ctx.read_mem(operand, sz) {
                    if sz == 1 {
                        v as u32
                    } else {
                        v as u32
                    }
                } else {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                };
                if sz == 1 {
                    let r = ctx.alu8(alu_op, a as u8, b as u8);
                    if is_reg {
                        ctx.regs[operand as usize] =
                            (ctx.regs[operand as usize] & 0xff00_0000) | r as u32;
                    } else if !ctx.write_mem(operand, 1, r as u64) {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                } else {
                    let r = ctx.alu(alu_op, a, b);
                    if is_reg {
                        ctx.regs[operand as usize] = r;
                    } else if !ctx.write_mem(operand, 4, r as u64) {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                }
                continue;
            }
            0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
                let b = imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0);
                { let r0 = ctx.regs[0]; ctx.regs[0] = ctx.alu(op / 8, r0, b); }
                continue;
            }
            0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => {
                let b = imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0) as u8;
                let alu_op = if op < 0x20 {
                    op / 8
                } else {
                    match op {
                        0x24 => 4,
                        0x2C => 7,
                        0x34 => 6,
                        _ => 1,
                    }
                };
                let r = ctx.alu8(alu_op, (ctx.regs[0] & 0xff) as u8, b);
                ctx.regs[0] = (ctx.regs[0] & 0xff00_0000) | r as u32;
                continue;
            }
            0x80 | 0x81 | 0x82 | 0x83 => {
                let byte_op = op & 1 == 0;
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let b32 = if byte_op {
                    (imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0) & 0xff) as u32
                } else {
                    imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0)
                };
                let b8 = (b32 & 0xff) as u8;
                if byte_op {
                    let a8 = if is_reg {
                        (ctx.regs[operand as usize] & 0xff) as u8
                    } else if let Some(v) = ctx.read_mem(operand, 1) {
                        (v & 0xff) as u8
                    } else {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    };
                    let r = ctx.alu8(regidx as u8, a8, b8);
                    if is_reg {
                        ctx.regs[operand as usize] =
                            (ctx.regs[operand as usize] & 0xff00_0000) | r as u32;
                    } else if !ctx.write_mem(operand, 1, r as u64) {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                } else {
                    let a32 = if is_reg {
                        ctx.regs[operand as usize]
                    } else if let Some(v) = ctx.read_mem(operand, 4) {
                        v as u32
                    } else {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    };
                    let r = ctx.alu(regidx as u8, a32, b32);
                    if is_reg {
                        ctx.regs[operand as usize] = r;
                    } else if !ctx.write_mem(operand, 4, r as u64) {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                }
                continue;
            }
            0x84 | 0x85 => {
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let b = if is_reg {
                    ctx.regs[operand as usize]
                } else if let Some(v) = ctx.read_mem(operand, 4) {
                    v as u32
                } else {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                };
                let a = ctx.regs[regidx];
                if op == 0x85 {
                    let r = a & b;
                    ctx.zf = r == 0;
                    ctx.sf = (r >> 31) & 1 == 1;
                } else {
                    let r = (a & 0xff) & (b & 0xff);
                    ctx.zf = r == 0;
                    ctx.sf = (r & 0x80) != 0;
                }
                continue;
            }
            0xF6 | 0xF7 => {
                let mut m = ctx.pc;
                let modf = (ctx.mem.get(m).unwrap_or(&0) >> 6) & 3;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let b = if modf == 3 {
                    imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0)
                } else {
                    imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0) as u32
                };
                let a = if is_reg {
                    ctx.regs[operand as usize]
                } else if let Some(v) = ctx.read_mem(operand, 4) {
                    v as u32
                } else {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                };
                if op == 0xF6 {
                    let r = (a & 0xff) & (b & 0xff);
                    ctx.zf = r == 0;
                    ctx.sf = (r & 0x80) != 0;
                } else if regidx == 0 {
                    let r = a & b;
                    ctx.zf = r == 0;
                    ctx.sf = (r >> 31) & 1 == 1;
                }
                continue;
            }
            0xC6 | 0xC7 => {
                let mut m = ctx.pc;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let v = if op == 0xC7 {
                    imm(&ctx.mem, &mut ctx.pc, 4).unwrap_or(0)
                } else {
                    imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0) as u32
                };
                if is_reg {
                    ctx.regs[operand as usize] = v;
                } else if !ctx.write_mem(operand, if op == 0xC7 { 4 } else { 1 }, v as u64) {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                }
                continue;
            }
            0x86 | 0x87 => {
                let sz: u8 = if op == 0x86 { 1 } else { 4 };
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                if is_reg {
                    { let tmp = ctx.regs[regidx]; ctx.regs[regidx] = ctx.regs[operand as usize]; ctx.regs[operand as usize] = tmp; }
                } else {
                    let av = match ctx.read_mem(operand, sz) {
                        Some(v) => v,
                        None => {
                            ctx.stop = Some(("oob", Some(pc0)));
                            break;
                        }
                    };
                    let rv = ctx.regs[regidx];
                    let newmem = if sz == 1 { rv as u64 & 0xff } else { rv as u64 };
                    if !ctx.write_mem(operand, sz, newmem) {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                    ctx.regs[regidx] = if sz == 1 {
                        (ctx.regs[regidx] & 0xff00_0000) | (av as u32 & 0xff)
                    } else {
                        av as u32
                    };
                }
                continue;
            }
            0x88 => {
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let v = ctx.regs[regidx] & 0xff;
                if is_reg {
                    ctx.regs[operand as usize] = (ctx.regs[operand as usize] & 0xff00_0000) | v;
                } else if !ctx.write_mem(operand, 1, v as u64) {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                }
                continue;
            }
            0x89 => {
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let v = ctx.regs[regidx];
                if is_reg {
                    ctx.regs[operand as usize] = v;
                } else if !ctx.write_mem(operand, 4, v as u64) {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                }
                continue;
            }
            0x8A | 0x8B => {
                let sz: u8 = if op == 0x8A { 1 } else { 4 };
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                if is_reg {
                    let v = ctx.regs[operand as usize];
                    ctx.regs[regidx] = if sz == 1 {
                        (ctx.regs[regidx] & 0xff00_0000) | (v & 0xff)
                    } else {
                        v
                    };
                } else if let Some(av) = ctx.read_mem(operand, sz) {
                    ctx.regs[regidx] = if sz == 1 {
                        (ctx.regs[regidx] & 0xff00_0000) | (av as u32)
                    } else {
                        av as u32
                    };
                } else {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                }
                continue;
            }
            0x8C => {
                let mut m = ctx.pc;
                let regidx = ((ctx.mem.get(m).unwrap_or(&0) >> 3) & 7) as usize;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                if is_reg {
                    ctx.regs[regidx] = ctx.regs[4];
                } else if !ctx.write_mem(operand, 4, ctx.regs[4] as u64) {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                }
                continue;
            }
            0xC0 | 0xC2 => {
                let imm = imm(&ctx.mem, &mut ctx.pc, 1).unwrap_or(0);
                let kind = (imm >> 4) & 3;
                let n = imm & 0x1f;
                let bit32 = (imm & 0x20) != 0;
                let mut m = ctx.pc;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                if !is_reg {
                    continue;
                }
                let r = ctx.regs[operand as usize];
                let s = if bit32 {
                    shift32(r, n, kind)
                } else {
                    shift8(r, n, kind)
                };
                ctx.regs[operand as usize] = if bit32 {
                    s
                } else {
                    (ctx.regs[operand as usize] & 0xff00_0000) | s
                };
                ctx.cf = if kind == 2 || kind == 0 {
                    n > 0 && ((r >> n.wrapping_sub(1)) & 1) == 1
                } else {
                    (r & 1) == 1
                };
                continue;
            }
            0xD0 | 0xD1 | 0xD2 | 0xD3 => {
                let mut m = ctx.pc;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                if !is_reg {
                    continue;
                }
                let n = match op {
                    0xD0 | 0xD1 => 1,
                    0xD2 => ctx.regs[1] & 0x1f,
                    0xD3 => ctx.regs[2] & 0x1f,
                    _ => 0,
                };
                let kind = (ctx.mem.get(pc0).unwrap_or(&0) & 7) >> 1;
                let r = ctx.regs[operand as usize];
                let s = shift32(r, n, kind as u32);
                ctx.regs[operand as usize] = s;
                ctx.cf = if kind == 2 {
                    n > 0 && ((r >> n.wrapping_sub(1)) & 1) == 1
                } else {
                    (r & 1) == 1
                };
                continue;
            }
            0xF9 => ctx.cf = true,
            0xFA => ctx.cf = false,
            0xFF => {
                let mut m = ctx.pc;
                let modrm = ctx.mem.get(m).copied().unwrap_or(0);
                let opc = (modrm >> 3) & 7;
                let (is_reg, operand) = match ctx.rm_operand(&mut m) {
                    Some(v) => v,
                    None => {
                        ctx.stop = Some(("oob", Some(pc0)));
                        break;
                    }
                };
                ctx.pc = m;
                let val = if is_reg {
                    ctx.regs[operand as usize]
                } else if let Some(v) = ctx.read_mem(operand, 4) {
                    v as u32
                } else {
                    ctx.stop = Some(("oob", Some(pc0)));
                    break;
                };
                match opc {
                    0 => {
                        if is_reg {
                            ctx.regs[operand as usize] =
                                ctx.regs[operand as usize].wrapping_add(1);
                        } else if !ctx.write_mem(operand, 4, (val + 1) as u64) {
                            ctx.stop = Some(("oob", Some(pc0)));
                            break;
                        }
                    }
                    1 => {
                        if is_reg {
                            ctx.regs[operand as usize] =
                                ctx.regs[operand as usize].wrapping_sub(1);
                        } else if !ctx.write_mem(operand, 4, (val - 1) as u64) {
                            ctx.stop = Some(("oob", Some(pc0)));
                            break;
                        }
                    }
                    2 => {
                        let target = if is_reg { val } else { operand };
                        let api_name = ctx
                            .iat_by_val
                            .get(&target)
                            .cloned()
                            .or_else(|| ctx.iat_slots.get(&(target as usize)).cloned());
                        let (ret, source, terminates) = if let Some(n) = &api_name {
                            ctx.api_response(n)
                        } else {
                            (0, "unresolved call target (zero)", false)
                        };
                        ctx.record_api(pc0, target, api_name.as_deref(), ret, source);
                        ctx.regs[0] = ret;
                        if terminates {
                            ctx.stop = Some(("os_transition", Some(pc0)));
                            break;
                        }
                        ctx.pc = m;
                    }
                    4 => ctx.push(val),
                    5 => {
                        ctx.stop = Some(("clean_ret", None));
                        break;
                    }
                    6 => {
                        let target = if is_reg { val } else { operand };
                        let api_name = ctx.iat_slots.get(&(target as usize)).cloned();
                        if api_name.is_some() {
                            ctx.record_api(
                                pc0,
                                target,
                                api_name.as_deref(),
                                0,
                                "jump into import table (synthesized stop; cannot emulate API body)",
                            );
                            ctx.stop = Some(("os_transition", Some(pc0)));
                            break;
                        }
                        ctx.pc = target as usize;
                    }
                    _ => {
                        ctx.stop = Some(("unsupported", Some(pc0)));
                        break;
                    }
                }
                continue;
            }
            _ => {
                ctx.stop = Some(("unsupported", Some(pc0)));
                break;
            }
        }
    }
    let (s, at) = ctx.stop.unwrap_or(("ins_cap", None));
    (executed, s, at, ctx.approx_call)
}

pub const DYN_UNPACK_MAX_BYTES: usize = 350 * 1024 * 1024;

fn read_u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16_at(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[derive(Debug, Clone, Default)]
pub struct PeLayout {
    pub entry: Option<usize>,
    pub is_64: bool,
    pub image_base: u32,
    pub section_count: usize,
    pub has_imports: bool,
    
    pub iat: BTreeMap<u32, String>,
    
    pub iat_slots: BTreeMap<usize, String>,
}

fn pe_layout(bytes: &[u8]) -> Option<PeLayout> {
    if bytes.len() < 0x80 || bytes[0] != 0x4d || bytes[1] != 0x5a {
        return None;
    }
    let pe_off = read_u32_at(bytes, 0x3c)? as usize;
    if &bytes.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let nsec = read_u16_at(bytes, coff + 2)? as usize;
    let opt_hdr = coff + 20;
    let opt_hdr_size = read_u16_at(bytes, coff + 16)? as usize;
    let magic = read_u16_at(bytes, opt_hdr)?;
    let is_64 = magic == 0x20b;
    let entry_rva = read_u32_at(bytes, opt_hdr + 0x10)?;
    let sec_hdr = opt_hdr + opt_hdr_size;
    let mut sections = Vec::new();
    for i in 0..nsec {
        let base = sec_hdr + i * 40;
        if base + 40 > bytes.len() {
            break;
        }
        let vsize = read_u32_at(bytes, base + 8)?;
        let va = read_u32_at(bytes, base + 12)?;
        let rva = read_u32_at(bytes, base + 20)?;
        sections.push((va, vsize, rva));
    }
    let rva_to_off = |rva: u32, secs: &[(u32, u32, u32)]| -> Option<usize> {
        let off: u32 = if secs.is_empty() {
            
            
            rva
        } else {
            let mut found = None;
            for &(va, vsize, r) in secs {
                if rva >= va && rva < va + vsize {
                    found = Some(rva - va + r);
                    break;
                }
            }
            found?
        };
        if (off as usize) < bytes.len() {
            Some(off as usize)
        } else {
            None
        }
    };

    let mut layout = PeLayout {
        entry: None,
        is_64,
        image_base: if is_64 {
            0
        } else {
            read_u32_at(bytes, opt_hdr + 28).unwrap_or(0)
        },
        section_count: nsec,
        has_imports: false,
        iat: BTreeMap::new(),
        iat_slots: BTreeMap::new(),
    };

    if entry_rva != 0 {
        if let Some(off) = rva_to_off(entry_rva, &sections) {
            if off < bytes.len() {
                layout.entry = Some(off);
            }
        }
    }

    if is_64 {
        return Some(layout);
    }

    let dd_off = opt_hdr + if is_64 { 0x70 } else { 0x60 };
    if dd_off + 16 > bytes.len() {
        return Some(layout);
    }
    let imp_rva = read_u32_at(bytes, dd_off + 8)?;
    let imp_off = read_u32_at(bytes, dd_off + 12)?;
    if imp_rva == 0 && imp_off == 0 {
        return Some(layout);
    }
    let mut dir_off: Option<usize> = rva_to_off(imp_rva, &sections);
    if dir_off.is_none() {
        dir_off = Some(imp_off as usize);
    }
    let dir_off = dir_off?;
    if dir_off + 20 > bytes.len() {
        return Some(layout);
    }
    layout.has_imports = true;
    let mut d = dir_off;
    for _ in 0..128 {
        if d + 20 > bytes.len() {
            break;
        }
        let orig_thunk = read_u32_at(bytes, d)?;
        let fwd_thunk = read_u32_at(bytes, d + 16)?;
        let name_rva = read_u32_at(bytes, d + 12)?;
        if orig_thunk == 0
            && fwd_thunk == 0
            && name_rva == 0
            && read_u32_at(bytes, d + 4)? == 0
        {
            break;
        }
        let dll_name = if name_rva != 0 {
            match rva_to_off(name_rva, &sections) {
                Some(off) => {
                    let mut s = String::new();
                    for b in &bytes[off..bytes.len().min(off + 64)] {
                        if *b == 0 {
                            break;
                        }
                        s.push(*b as char);
                    }
                    s
                }
                None => String::new(),
            }
        } else {
            String::new()
        };
        let thunk_src = if orig_thunk != 0 {
            orig_thunk
        } else {
            fwd_thunk
        };
        if thunk_src != 0 {
            if let Some(toff) = rva_to_off(thunk_src, &sections) {
                let mut t = toff;
                for _ in 0..4096 {
                    if t + 4 > bytes.len() {
                        break;
                    }
                    let thunk = read_u32_at(bytes, t)?;
                    if thunk == 0 {
                        break;
                    }
                    let name = if thunk & 0x8000_0000 != 0 {
                        format!("ordinal_{}", thunk & 0xffff)
                    } else if let Some(hn_off) = rva_to_off(thunk & 0x7fff_ffff, &sections) {
                        let mut s = String::new();
                        for b in &bytes[hn_off.saturating_add(2)..bytes.len().min(hn_off.saturating_add(2) + 64)]
                        {
                            if *b == 0 {
                                break;
                            }
                            s.push(*b as char);
                        }
                        s
                    } else {
                        String::new()
                    };
                    let qualified = if !dll_name.is_empty() && !name.is_empty() {
                        format!("{}!{}", dll_name, name)
                    } else {
                        name
                    };
                    layout.iat_slots.insert(t, qualified.clone());
                    layout.iat.insert(thunk, qualified);
                    t += 4;
                }
            }
        }
        d += 20;
    }
    Some(layout)
}

pub fn dyn_unpack_gated(bytes: &[u8]) -> DynUnpackReport {
    if bytes.len() > DYN_UNPACK_MAX_BYTES {
        return DynUnpackReport {
            status: "skipped_large".to_string(),
            entry: 0,
            executed: 0,
            stopped_at: None,
            unsupported_insn: None,
            approx_call: false,
            entropy_before: shannon_entropy(bytes),
            entropy_after: 0.0,
            recovered_imports: Vec::new(),
            revealed_strings: Vec::new(),
            probes: Vec::new(),
            api_calls: Vec::new(),
            cpu_model: String::new(),
            cpu_model_source: "not evaluated".to_string(),
            notes: vec![format!(
                "dynamic unpack skipped: sample {} bytes exceeds the {} byte emulator limit; use a live VM",
                bytes.len(),
                DYN_UNPACK_MAX_BYTES
            )],
        };
    }
    dyn_unpack(bytes)
}

pub fn dyn_unpack(bytes: &[u8]) -> DynUnpackReport {
    let mut notes: Vec<String> = Vec::new();
    let before = shannon_entropy(bytes);
    let pre_strings = extract_strings(bytes, 4);
    let pre_set: BTreeSet<&str> = pre_strings.iter().map(|s| s.value.as_str()).collect();

    let layout = pe_layout(bytes).unwrap_or_default();
    let entry = layout.entry.unwrap_or(0);
    if entry > 0 {
        notes.push(format!(
            "emulation started at PE entry point (file offset 0x{:x})",
            entry
        ));
    } else {
        notes.push("no valid PE entry point; emulation started at file offset 0".to_string());
    }
    if layout.has_imports {
        notes.push(format!(
            "sample import table parsed ({} IAT slots, image base 0x{:x}) - indirect calls are resolved against the sample's own import table; all synthesized return values are labeled as such",
            layout.iat.len(),
            layout.image_base
        ));
    }

    let mut ctx = Ctx {
        mem: bytes.to_vec(),
        regs: [0u32; 8],
        stack: [0u32; 256],
        esp: 0,
        zf: false,
        sf: false,
        of: false,
        cf: false,
        pc: entry,
        approx_call: false,
        stop: None,
        probes: Vec::new(),
        api_calls: Vec::new(),
        iat_by_val: layout.iat.clone(),
        iat_slots: layout.iat_slots.clone(),
        alloc_ptr: SYNTH_REGION,
    };
    let (executed, status, stopped_at, approx) = emulate(&mut ctx, EMU_INSN_CAP);
    let after = shannon_entropy(&ctx.mem);
    let post_strings = extract_strings(&ctx.mem, 4);
    let recovered = import_hints(&post_strings);
    let revealed: Vec<String> = post_strings
        .iter()
        .filter(|s| !pre_set.contains(s.value.as_str()))
        .filter(|s| s.value.chars().any(|c| c.is_ascii_alphabetic()))
        .map(|s| s.value.clone())
        .take(48)
        .collect();
    if approx {
        notes.push("call approximated as jmp (call stack not tracked)".to_string());
    }
    if status == "clean_ret" && !recovered.is_empty() {
        notes.push(format!(
            "dynamic unpack: {} instructions emulated, {} imports revealed after decryption",
            executed,
            recovered.len()
        ));
    }
    if status == "unsupported" {
        notes.push(
            "emulator stopped at an instruction outside the emulated x86 subset (commercial packers such as UPX/Themida need a live, network-cut VM)"
                .to_string(),
        );
    }
    let unsup = if status == "unsupported" {
        stopped_at.and_then(|i| bytes.get(i).copied())
    } else {
        None
    };
    let cpu_model = "GenuineIntel / physical-core (synthesized deception answer)".to_string();
    let cpu_model_source = if ctx.probes.iter().any(|p| p.kind == "cpuid") {
        "synthesized (deception profile: physical host, no debugger)".to_string()
    } else {
        "synthesized (deception profile applied; no CPUID probe observed)".to_string()
    };
    DynUnpackReport {
        status: status.to_string(),
        entry: entry as u64,
        executed,
        stopped_at: stopped_at.map(|v| v as u64),
        unsupported_insn: unsup,
        approx_call: approx,
        entropy_before: before,
        entropy_after: after,
        recovered_imports: recovered,
        revealed_strings: revealed,
        probes: ctx.probes,
        api_calls: ctx.api_calls,
        cpu_model,
        cpu_model_source,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xor_stub_sample() -> Vec<u8> {
        const KEY: u8 = 0x5a;
        const PAYLOAD_OFF: u32 = 0x40;
        let plain = b".text\x00\x00\x00kernel32.dll\x00\x00\x00\x00CreateRemoteThread\x00VirtualAllocEx\x00WriteProcessMemory\x00RegSetValueExW\x00ransom_note.txt\x00";
        let xored: Vec<u8> = plain.iter().map(|b| b ^ KEY).collect();
        let mut file = vec![0u8; PAYLOAD_OFF as usize];
        file[0] = 0xB8;
        file[1..5].copy_from_slice(&PAYLOAD_OFF.to_le_bytes());
        file[5] = 0xB9;
        file[6..10].copy_from_slice(&(plain.len() as u32).to_le_bytes());
        file[10] = 0x80;
        file[11] = 0x28;
        file[12] = KEY;
        file[13] = 0x40;
        file[14] = 0xE2;
        file[15] = 0xFA;
        file[16] = 0xC3;
        file.extend(xored);
        file
    }

    #[test]
    fn emulates_xor_decrypt_stub() {
        let sample = xor_stub_sample();
        let rep = dyn_unpack(&sample);
        assert_eq!(rep.status, "clean_ret");
        assert!(rep.executed > 200);
        assert!(rep
            .recovered_imports
            .iter()
            .any(|s| s == "CreateRemoteThread"));
        assert!(rep
            .recovered_imports
            .iter()
            .any(|s| s == "WriteProcessMemory"));
    }

    #[test]
    fn unsupported_instruction_stops_cleanly() {
        let mut b = vec![0u8; 16];
        b[0] = 0xD8;
        let rep = dyn_unpack(&b);
        assert_eq!(rep.status, "unsupported");
        assert!(rep.executed >= 1);
        assert!(rep.notes.iter().any(|n| n.contains("outside the emulated")));
    }

    #[test]
    fn cpuid_probe_is_intercepted_and_labeled_synth() {
        
        let mut b = vec![0u8; 12];
        b[0] = 0xB8;
        b[1..5].copy_from_slice(&1u32.to_le_bytes());
        b[5] = 0x0F;
        b[6] = 0xA2;
        b[7] = 0xC3;
        let rep = dyn_unpack(&b);
        assert_eq!(rep.status, "clean_ret");
        assert_eq!(rep.probes.len(), 1);
        assert_eq!(rep.probes[0].kind, "cpuid");
        assert!(rep
            .probes[0]
            .note
            .contains("synthesized"));
        
        assert_eq!(rep.cpu_model_source, "synthesized (deception profile: physical host, no debugger)");
    }

    #[test]
    fn iat_parser_returns_names_from_own_import_table() {
        let file = build_test_pe_with_imports();
        let layout = pe_layout(&file).expect("PE layout parsed");
        assert!(layout.has_imports);
        assert!(layout.entry.is_some());
        
        assert!(
            layout.iat.values().any(|n| n.contains("kernel32.dll!GetProcAddress")),
            "IAT should map a thunk value to kernel32.dll!GetProcAddress, got: {:?}",
            layout.iat
        );
    }

    #[test]
    fn dyn_unpack_observes_probe_and_named_iat_call() {
        let file = build_test_pe_with_imports();
        let rep = dyn_unpack(&file);
        assert_eq!(rep.status, "clean_ret");
        
        assert!(
            rep.probes.iter().any(|p| p.kind == "cpuid"),
            "CPUID probe should be observed, got: {:?}",
            rep.probes
        );
        
        assert_eq!(rep.api_calls.len(), 1);
        assert_eq!(
            rep.api_calls[0].name.as_deref(),
            Some("kernel32.dll!GetProcAddress")
        );
        assert!(rep.api_calls[0].ret_source.contains("synthesized"));
        
        assert_eq!(rep.entry, 0x200);
    }

    
    
    fn build_test_pe_with_imports() -> Vec<u8> {
        
        
        
        
        const PE_OFF: usize = 0x80;
        const IMPDIR_OFF: u32 = 0x180; 
        const IAT_OFF: u32 = 0x190; 
        const DLL_OFF: u32 = 0x1B0; 
        const HINT_OFF: u32 = 0x1D0; 
        const CODE_OFF: u32 = 0x200; 
        const TOTAL: usize = 0x210;
        let mut file = vec![0u8; TOTAL];
        file[0] = 0x4d;
        file[1] = 0x5a;
        file[0x3c..0x40].copy_from_slice(&(PE_OFF as u32).to_le_bytes());
        file[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");

        let coff = PE_OFF + 4;
        let mut p = coff;
        file[p..p + 2].copy_from_slice(&0x14cu16.to_le_bytes()); 
        p += 2;
        file[p..p + 2].copy_from_slice(&0u16.to_le_bytes()); 
        p += 2;
        p += 4; 
        p += 4; 
        p += 4; 
        file[p..p + 2].copy_from_slice(&0x40u16.to_le_bytes()); 
        p += 2;
        p += 2; 
        let opt_hdr = p;
        file[opt_hdr..opt_hdr + 2].copy_from_slice(&0x10bu16.to_le_bytes()); 
        
        file[opt_hdr + 0x10..opt_hdr + 0x14].copy_from_slice(&CODE_OFF.to_le_bytes());
        
        
        file[opt_hdr + 0x68..opt_hdr + 0x6C].copy_from_slice(&IMPDIR_OFF.to_le_bytes());
        file[opt_hdr + 0x6C..opt_hdr + 0x70].copy_from_slice(&0x10u32.to_le_bytes());

        
        
        
        
        
        
        let code: [u8; 15] = [
            0xB8, 0x01, 0x00, 0x00, 0x00, 
            0x0F, 0xA2, 
            0xB8, 0xD0, 0x01, 0x00, 0x00, 
            0xFF, 0xD0, 
            0xC3, 
        ];
        file[CODE_OFF as usize..CODE_OFF as usize + code.len()].copy_from_slice(&code);

        
        
        
        file[IMPDIR_OFF as usize..IMPDIR_OFF as usize + 4]
            .copy_from_slice(&IAT_OFF.to_le_bytes());
        file[IMPDIR_OFF as usize + 12..IMPDIR_OFF as usize + 16]
            .copy_from_slice(&DLL_OFF.to_le_bytes());
        file[IMPDIR_OFF as usize + 16..IMPDIR_OFF as usize + 20]
            .copy_from_slice(&IAT_OFF.to_le_bytes());

        let dll = b"kernel32.dll\0";
        file[DLL_OFF as usize..DLL_OFF as usize + dll.len()].copy_from_slice(dll);

        
        
        file[IAT_OFF as usize..IAT_OFF as usize + 4]
            .copy_from_slice(&HINT_OFF.to_le_bytes());
        file[IAT_OFF as usize + 4..IAT_OFF as usize + 8].copy_from_slice(&[0u8; 4]);

        
        let name = b"GetProcAddress";
        file[HINT_OFF as usize] = name.len() as u8;
        file[HINT_OFF as usize + 1] = 0;
        file[HINT_OFF as usize + 2..HINT_OFF as usize + 2 + name.len()]
            .copy_from_slice(name);
        file
    }

    #[test]
    fn pe_entry_point_resolved_from_header() {
        
        
        let stub = xor_stub_sample();
        let stub_off: usize = 0x100; 
        let rva: u32 = 0x100;
        let total = stub_off + stub.len();
        let mut file = vec![0u8; total];

        
        file[0] = 0x4d;
        file[1] = 0x5a; 
        let pe_off = 0x80usize;
        file[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

        
        file[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        let mut p = coff;
        file[p..p + 2].copy_from_slice(&0x14cu16.to_le_bytes()); 
        p += 2;
        file[p..p + 2].copy_from_slice(&1u16.to_le_bytes()); 
        p += 2;
        p += 4; 
        p += 4; 
        p += 4; 
        file[p..p + 2].copy_from_slice(&0x40u16.to_le_bytes()); 
        p += 2;
        p += 2; 
        let opt_hdr = p;

        
        let mut o = opt_hdr;
        file[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes()); 
        o += 2;
        o += 1; 
        o += 1; 
        o += 4; 
        o += 4; 
        o += 4; 
        file[o..o + 4].copy_from_slice(&rva.to_le_bytes()); 

        
        
        
        
        let sec_hdr = opt_hdr + 0x40;
        file[sec_hdr..sec_hdr + 8].copy_from_slice(b".text\0\0\0");
        let mut s = sec_hdr + 8;
        file[s..s + 4].copy_from_slice(&0x200u32.to_le_bytes()); 
        s += 4;
        file[s..s + 4].copy_from_slice(&rva.to_le_bytes()); 
        s += 4;
        file[s..s + 4].copy_from_slice(&(stub.len() as u32).to_le_bytes()); 
        s += 4;
        file[s..s + 4].copy_from_slice(&rva.to_le_bytes()); 
        s += 4;
        s += 8; 
        s += 4; 
        file[s..s + 4].copy_from_slice(&0x60000040u32.to_le_bytes()); 

        
        file[stub_off..stub_off + stub.len()].copy_from_slice(&stub);

        let rep = dyn_unpack(&file);
        assert_eq!(
            rep.entry,
            stub_off as u64,
            "emulator must start at the PE entry point, not file offset 0"
        );
        assert!(rep.notes.iter().any(|n| n.contains("PE entry point")));
        
        assert_eq!(rep.status, "clean_ret");
    }
}
