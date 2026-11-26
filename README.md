# Pry

Anomalous-interaction search and attribution engine for security research.

- Rust: core engine (`crates/pry-core`, `crates/pry-ffi`)
- C: FFI bridge (`c-bridge/bridge.h`, `c-bridge/bridge.c`)
- Go: client, orchestration, LLM naming (`go-client/`)

C is the only FFI hub. Rust and Go never call each other directly.

## Layout

```
crates/
  pry-core/       pure Rust engine: model, model_lib, feature_store, search, attribution, report, sandbox, reverse
  pry-ffi/        Rust cdylib/staticlib exporting pry_rust_* (incl. sandbox/evolve/reverse/features/models)
c-bridge/
  bridge.h        stable C ABI: pry_bridge_* (incl. sandbox/evolve/reverse/features/models)
  bridge.c        pure forward + ownership convention
go-client/
  cmd/pry/        CLI entry (-interactions, -samples, -serve, -reverse, -batch, -report, -features, -rules, -models)
  pkg/engine/     high-level scan API
  pkg/sandbox/    malware-research sandbox orchestration
  pkg/evolve/     evolutionary search + preset API
  pkg/reverse/    binary reverse-engineering API (PE/ELF, x86, CFG, signatures, unknown features)
  pkg/rules/      threat-intel rule pack API (ATT&CK import mapping, C2 behavioral patterns)
  pkg/report/     red-team Markdown report bundling
  pkg/workbench/  local browser console exposing all skills over HTTP
  pkg/bridge/     pure-Go DLL loader (syscall.LoadDLL, no cgo)
  pkg/llm/        optional LLM naming
models/           protocol state machines from public RFCs (tcp, http2, dns, redis, tls, mqtt)
rules/            threat-intel rule pack (MITRE ATT&CK technique→API map, C2 behavioral patterns)
tools/            build_all.bat one-click build (Rust→C→Go→DLL copy) + gen_corpus.py
bin/              compiled runtime: pry.exe + pry_bridge.dll + pry_ffi.dll
examples/scan/    sample interactions + run.sh
examples/sandbox/ sample sandbox samples
examples/model_scans/ per-protocol anomaly sets: one JSON per RFC model, each with a
  clean trace plus protocol_violation / authz / resource cases
examples/bins/    binary test corpus for the reverse pipeline
tests/            C + Python smoke tests (incl. sandbox/evolve/reverse/feature_store/rules)
build_bridge.bat  MSVC: compile the C bridge into build/pry_bridge.dll
build_go.bat      Go: build bin/pry.exe with CGO_ENABLED=0
```

## Build

Requires: Rust toolchain, Visual Studio Build Tools (MSVC `cl.exe`), Go 1.21+.
No MinGW or cgo is needed: the Go client loads `pry_bridge.dll` at runtime
via the standard library (`syscall.LoadDLL`), and `pry_bridge.dll` links
against the Rust cdylib import library.

One command builds the whole chain (Rust → C bridge → Go → DLL copy) and
prints `BUILD ALL OK` when the runtime is ready:

```
tools\build_all.bat
```

The same four steps run manually:

```
cargo build --release --manifest-path crates/Cargo.toml
build_bridge.bat     MSVC: c-bridge/bridge.c + pry_ffi.dll.lib -> build/pry_bridge.dll
build_go.bat         go build -CGO_ENABLED=0 -> bin/pry.exe
copy build\pry_bridge.dll bin\
copy crates\target\release\pry_ffi.dll bin\
```

Runtime layout next to `pry.exe`:

```
bin/
  pry.exe           Go client (pure Go, no cgo)
  pry_bridge.dll    C FFI hub (the only language boundary layer)
  pry_ffi.dll       Rust engine cdylib
```

`pry_bridge.dll` is still the single FFI hub — Rust and Go never link
against each other. Go resolves `pry_bridge_*` symbols by name with
`syscall.LoadDLL` / `FindProc`; output strings come back as Rust-allocated
NUL-terminated buffers freed through `pry_bridge_free_string`.

`build_bridge.bat` expects MSVC environment variables from
`vcvars64.bat` (VS 2026 in this layout, editable at the top of the script).
The C bridge compiles to a DLL that imports the Rust cdylib's import
library (`pry_ffi.dll.lib`), so no Rust static library or system library
enumeration is required.

## FFI contract

- Strings cross the boundary as NUL-terminated C strings.
- `pry_bridge_run_scan` returns a `pry_result_t` whose `payload` is owned by the Rust side; the caller frees it with `pry_bridge_free_string`.
- `pry_bridge_model_new` returns an opaque pointer; `pry_bridge_model_free` releases it.
- All JSON payloads are passed as UTF-8 strings.
- Enum fields that cross the boundary (`actor`, `class`, `severity`, `kind`, `op`) use lowercase / snake_case JSON names.
- The pure-Go loader calls the `_ex` variants (`pry_bridge_run_scan_ex`, `pry_bridge_reverse_ex`, `pry_bridge_rule_attck_map_ex`, ...) which take an explicit `char **out` out-parameter instead of returning a `pry_result_t` struct — `syscall` cannot pass C structs by value across the ABI. Input strings live on the Go heap for the duration of the call (read-only, not freed by C); output strings are Rust-allocated and released via `pry_bridge_free_string`.

## Use

```
bin\run_workbench.bat                 double-click launcher (self-check + engine warmup + workbench)
pry.exe                               same as above: double-clicking the exe also starts the app
pry.exe -demo                         one-shot built-in demo scan, then exit
pry.exe -protocol http2 -version 0.9 -interactions examples/scan/sample_interactions.json
pry.exe -reverse examples/bins/pe_shell.bin -features features.json
```

**This software is produced by the AlphaFear team. (Pry is built by the AlphaFear team).**

Double-clicking `pry.exe` (or `run_workbench.bat`) starts the whole application:
the engine warms up, then the workbench stays resident at `127.0.0.1:5678`.
With no arguments the `rules/`, `models/` and `examples/model_scans/`
directories are auto-discovered next to the exe; `-demo` keeps the old
run-once-and-exit behavior. The launcher self-checks the runtime layout,
kills stale instances and busy port 5678 first (the classic `0x80070005`
is a locked DLL or an AV block on freshly-built unsigned binaries — allow
the folder in your AV and re-run).

## Workbench

`pry -serve` starts the Pry engine (it runs a warm-up scan to confirm the
engine is live), then opens a local admin console at `127.0.0.1:5678`
(override with `-port N`).

### Operator registration & login

The console is gated. On first open you get a **Register / Sign in** screen
(the first account is created at registration time; later operators sign in).
Accounts persist to `users.json` next to the binary (`-users <path>` to
override) as `salt + SHA-256` hashes — no plaintext passwords. Sessions are
HMAC-signed, HttpOnly cookies valid for 12 hours.

Both the register and sign-in forms require a **human check** first: the
console pulls a short arithmetic challenge (`POST /api/auth/captcha`, e.g.
`3 + 4 = ?`) and the answer is verified server-side before the credential
check runs. Field rules are enforced on both the UI and the server:

- **Username** — 2–32 characters, letters / digits only (no special characters).
- **Password** — at least 5 characters, letters / digits only (no special characters).
  Registration asks for it **twice** (password + confirm password) and both the
  UI and the server reject the request when the two do not match; sign-in uses
  a single password field. The username field is always visible, on both tabs.

- `POST /api/auth/captcha` — issue a challenge `{token, question}`
- `POST /api/auth/register` — create an operator (username + email, password twice
  for confirmation, captcha + `answer` required; 409 if the name exists)
- `POST /api/auth/login` — sign in (username + a single password + captcha; sets the session cookie)
- `POST /api/auth/logout` — drop the session
- `GET /api/auth/me` — current operator or 401

**Auto-fetch:** once signed in the console loads its own data instead of
waiting for pasted JSON — the scan view auto-loads the first RFC model's
per-protocol sample set into the interactions box, the threat-intel view
auto-runs the rule-pack listing, and the reverse view auto-refreshes the
feature store.

Every other `/api/*` endpoint requires a valid session cookie and returns
401 until you register / sign in. The UI shows the login screen first and
drops back to it automatically when a session expires.

### Admin console layout

Once signed in you get a left **sidebar navigation + top bar + spacious
content** layout (an admin-backend IA, not a dense card dump). The sidebar
switches between:

- **Anomalous scan** — RFC model selector + interactions, with the expected-vs-actual checklist
- **Deception sandbox** — isolation + deception layers, presets, per-sample probe accounting
- **Virtual lab** — a fake Windows desktop VM: drop a real malware sample in,
  press Execute, and the reverse pipeline + deception layer run inside the VM
  (masked CPUID, spoofed clock/MAC/hardware) so the sample believes it is on a
  physical host and releases its full behavior; the live execution log and the
  import→MITRE ATT&CK map are real engine output
- **Evolutionary search** — preset + seed mutation run
- **Reverse analysis** — binary input + feature-store archiving
- **Unpack / de-shell** — standalone un-shell view: static XOR key brute-force, packer scan, adaptive entropy map, plus a bounded x86 dynamic unpacker that runs self-decryption stubs without executing host code; all fed by the same reverse pipeline
- **Attribution** — report class breakdown / root-cause weighting
- **Threat intel** — ATT&CK import mapping + C2 pattern lookup
- **LLM naming** — optional OpenAI-compatible category naming
- **Overview** — presets + the full list of exposed Pry skills

Under the layout, the HTTP skill endpoints are:

- `POST /api/scan` — anomalous-interaction search + attribution
- `POST /api/models` — list the RFC protocol models in the `-models` directory;
  when the scan view picks one, the scan runs against that real state machine
- `POST /api/model-samples` — per-protocol anomaly sample sets (with written
  expectations); the scan view auto-loads the set for the selected model and
  renders an **expected vs actual** checklist after the scan
- `POST /api/evolve` — evolutionary mutation search (invents attack classes)
- `POST /api/reverse` — binary analysis (PE/ELF, x86, CFG, pseudocode, features)
- `POST /api/features` — feature store (archive / match / promote / list)
- `POST /api/rules` — threat-intel rule pack (ATT&CK import mapping + C2 patterns)
- `POST /api/vm-tray` — list the real binary samples the Virtual Lab auto-loads
- `POST /api/vm` — run a sample inside the VM: reverse-parse + import→MITRE ATT&CK mapping + deception probe accounting (all real engine output)
- `POST /api/presets` — the four quick-option presets
- `POST /api/attributes` — anomaly-class breakdown + root-cause weighting
- `POST /api/llm` — optional LLM category naming / report summary
- `GET /api/skills` — machine-readable list of exposed capabilities

```
pry -serve -models models -rules rules -bins examples/bins -features features.json -users users.json
```

Open the printed URL, register an operator, and the sidebar-driven console
takes over; each nav item is a live Pry skill.

### Protocol model library

`models/` ships pre-built protocol state machines the engine loads directly
(`pry_rust_load_model_dir` / `pry_rust_model_by_name` over the C ABI).
Each model is a complete state machine derived from the public RFC:

| model | RFC | states | actions | rules |
|---|---|---|---|---|
| `tcp` | RFC 793 | 11 | 10 | 27 |
| `http2` | RFC 9113 | 7 | 13 | 27 |
| `dns` | RFC 6891 | 6 | 12 | 17 |
| `redis` | RESP 2 | 6 | 34 | 54 |
| `tls` | RFC 8446 | 9 | 12 | 29 |
| `mqtt` | MQTT 5.0 | 7 | 16 | 23 |

### Threat-intel rule pack

`rules/` ships two packs the engine loads at runtime (no recompile):

- **`attck_techniques.json`** — 20 MITRE ATT&CK techniques mapped to the
  Windows / NTDLL APIs that implement them. `pry_rust_rule_attck_map`
  takes a list of imported API names and returns which ATT&CK technique IDs
  each one maps to. This is the data-driven backbone: when the reverse
  pipeline flags `CreateRemoteThread` or `NtMapViewOfSection`, the rule pack
  immediately tells you that is T1055 (Process Injection).

- **`c2_behavior.json`** — 14 behavioral C2 indicators (DNS tunneling
  entropy threshold, HTTP beacon periodicity, ICMP tunneling, JA3
  fingerprint, LSASS access, WMI fileless execution, PsExec-style SMB
  pipe + service combo, etc.), each with a numeric threshold, the unit it
  is measured in, and its MITRE technique reference. `pry_rust_rule_c2_patterns`
  returns the full pattern list or filters by technique ID prefix.

```
pry -rules rules -reverse samples/pe_shell.bin
# maps import hints from the reverse report to ATT&CK technique IDs
```

### Binary test corpus

`examples/bins/` provides real parseable binary structures feeding the
reverse pipeline (PE, ELF64, high-entropy blob, clean program with an
import table). `tools/gen_corpus.py` regenerates them.

### Batch scan and report export

```
pry -batch examples/scan -report out/report.md
pry -reverse examples/bins/pe_shell.bin -features ./features.json
pry -interactions x.json -report out/report.md
```

`-report` writes a red-team Markdown bundle (scan, sandbox, evolution,
reverse, and feature-store sections) via `pkg/report`.

### Quick presets

| preset | generations | population | isolation | deception |
|---|---|---|---|---|
| `quick` | 0 | 8 | no_network, memory_cap | clock, mac, cpu_id |
| `standard` | 4 | 16 | full strict | clock, mac, cpu_id |
| `deep` | 12 | 32 | full strict | + device fingerprint |
| `evasion` | 6 | 16 | full strict | + device fingerprint |

Pick one in the workbench and the matching isolation policy, deception
profile, and evolution depth are applied automatically.

### Reverse-engineering accessory

Pry ships a first-class reverse toolchain in the workbench:
`POST /api/reverse` takes a binary (hex or base64) and returns the parsed
format, sections, extracted strings, import hints, an x86 disassembly, a
control-flow graph, C-like pseudocode, and a static unpack report. The unpack
result is also rendered in a dedicated **Unpack / de-shell** sidebar view, so
you can drop a large sample there directly without re-running the full reverse
analysis. Samples up to **350 MB** are supported (anything larger is rejected
with HTTP 413 before the engine runs).

```
pry -serve
# open the workbench, use the "Reverse engineering" card
```

What it does:
- detects PE / ELF / Mach-O / raw from the magic bytes
- extracts printable strings and a feature signature (format, djb2 prefix,
  string count, import hints, Shannon entropy)
- disassembles the code region into x86 instructions
- builds basic blocks and a CFG, then emits C-like pseudocode
- surfaces suspicious API imports (CreateRemoteThread, VirtualAlloc, ...)
  so analysts can see what a sample is reaching for

**Static unpack / de-shell** (on every reverse report, the `unpack` field):
- PE section-table XOR brute-force — when a shell has obfuscated the section
  table, Pry tries 1-byte then 2-byte cyclic XOR keys against a structural
  score (section names starting with `.`, plausible size fields) and reports
  the recovered key, the recovered section table, and any import hints that
  re-emerge after decryption
- Packer-magic scan — known packer signatures (UPX!/MEW/FSG/Themida/Enigma/
  VMProtect, ...) are flagged by name
- Entropy window map — a per-4KB Shannon-entropy scan that marks the
  encrypted / packed regions so you can see *where* the payload lives

**Dynamic unpack / de-shell** (on every reverse report, the `dyn_unpack`
field, rendered in the same Unpack / de-shell view):
- A bounded x86-32 instruction emulator (200k-instruction cap) executes the
  sample's self-decryption stub inside a sandboxed register/memory context —
  no code is ever run on the host. Emulation starts at the PE entry point
  (resolved from the section table), not at file offset 0. The emulated
  subset covers the instruction families a decryption loop actually uses:
  ALU (ADD/OR/ADC/SBB/AND/XOR/CMP/SUB/TEST), MOV, register inc/dec,
  PUSH/POP, LOOP/JCC, shifts (SHL/SHR/ROL/ROR/SAL/SAR), 8-bit and 32-bit
  forms, and CALL/RET
- After emulation, Pry compares strings and entropy before vs after:
  imports hidden behind runtime XOR / self-decrypting stubs re-emerge in
  `recovered_imports`, and the newly visible strings appear in
  `revealed_strings`
- The emulator shares the pipeline's 350 MB ceiling; because execution is
  bounded at 200k instructions, even a full-size sample costs a bounded
  amount of work and stops cleanly the moment it leaves the emulated
  instruction subset
- Bundled corpus samples: `examples/bins/xor_stub.bin` (self-decryption
  XOR stub that hides its kernel32 import table — static unpack reports it
  as unpacked, the dynamic unpacker executes the stub and recovers
  `CreateRemoteThread` / `WriteProcessMemory` etc.) and
  `examples/bins/probe_pe.bin` (entry point fires a CPUID anti-analysis
  probe and an IAT call, exercising the anti-unpack layer below)

**Anti-unpack / anti-analysis layer** (part of the dynamic unpacker, in
the `dyn_unpack` report):
- Intercepts the probe instruction families commercial shells use to
  detect a sandbox or debugger: CPUID (hypervisor-bit check), RDTSC
  timing, RDMSR/WRMSR, the self-modifying descriptor group
  (SGDT/SIDT/LGDT/LLDT/SLLT/STR), I/O port reads/writes (PS/2, COM,
  LPT timing tricks), INT3/INT1 breakpoints, HLT, and SYSCALL/SYSENTER.
  Every probe the sample *actually fires* is recorded in
  `dyn_unpack.probes` with its file offset — that list is observed
  behavior, not a guess
- IAT-mediated calls (call [IAT] / call eax where the value is an import
  table slot) are resolved against **the sample's own parsed import
  table**: `dyn_unpack.api_calls[].name` is a real string such as
  `kernel32.dll!GetProcAddress`, extracted from the binary's import
  directory (both the Original and Forwarder thunk chains are walked,
  PE32 and PE32+)
- Honest-data boundary, enforced in the report itself: only the probe
  addresses and the API names are real observations. The *responses* the
  emulator invents for those probes — "physical Intel CPU, hypervisor bit
  clear", "no debugger present", synthesized memory allocations, zero
  return values — are labeled `synthesized` in `probes[].note`,
  `api_calls[].ret_source`, `cpu_model_source`, and `notes`. The Unpack /
  de-shell view renders real observations and synthesized answers in two
  separate, visually distinct sections so they can never be read as one
  fact

Limits: static unpacking covers XOR / section-table shells; the dynamic
unpacker covers self-decryption stubs that stay inside the emulated x86
subset and the anti-unpack layer answers their *detection* probes with
labeled-synthetic "physical machine, no debugger" responses while
recording the probes and IAT calls that are genuinely observed. Commercial
packers (UPX-style compression, Themida/VMProtect mutation) still
outperform this layer: they either execute instruction families outside
the emulated subset, rely on live kernel state the emulator cannot model
correctly, or virtualize their payload entirely. For those, Pry's
Virtual Lab (live, network-cut detonation) remains the correct tool, and
the `probes` / `api_calls` / `recovered_imports` lists from the dynamic
unpacker give you a defensible, evidence-based read on what the shell
tried to do before you detonate it.

Every result panel (reverse, scan, evolve, attribution, LLM, virtual lab) has
a **Copy result** button that copies the full output to the clipboard for
pasting into reports or chat.

The reverse pipeline is a general-purpose binary-analysis toolchain: feed it
a PE/ELF/Mach-O image, get back its structure, instructions, control flow,
and feature fingerprint. Typical inputs in the workbench are your own
builds, isolated samples under the sandbox, and open-source binaries.

### Feature store and unknown-feature archiving

Every reverse analysis also captures **unknown features**: high-entropy
regions, unusual strings, irregular control flow, and import calls that do
not match the built-in hint list. These are stored as `unknown_features`
in the report — they are never dismissed as "not a known signature."

The feature store (`FeatureStore`) is a plain JSON file. Start Pry with
`-features ./features.json` and the workbench will:

- **archive** unknown features into the store after each reverse run
- **match** new samples against the store: hits are split into
  `known` (promoted), `archived` (seen before, not yet promoted), and
  `novel` (never seen)
- **promote** an archived feature to `known` when you confirm it

The store is data, not code: adding new signatures never requires a
recompile. The workbench exposes this through `POST /api/features`
(actions: `archive`, `promote`, default = list).

## Deception-layer sandbox (anti-VM / anti-sandbox research VM)

`pry -samples examples/sandbox/sample_data.json` runs sample *behavior
traces* inside a software sandbox instead of launching the sample on a
host. The workbench exposes the full configuration on a dedicated card:

- **Isolation layer** (checkboxes + memory cap): `no_network`,
  `no_persistence`, `memory_cap`, `process_lock`, cap in MB.
- **Deception layer** (every axis is editable): frozen unix clock,
  host-shaped MAC, CPUID virtualization-bit masking, GPU and disk-serial
  device fingerprints.
- **Presets** (`quick` / `standard` / `deep` / `evasion`) auto-fill every
  axis, or leave the preset off and tune manually.
- **Probe accounting**: per sample, the anti-sandbox probes it fired are
  listed with `evaded` / `detected` markers and a detail string; the
  report totals `probes_evaded` vs `probes_total` and carries the same
  anomaly classification as a normal scan.

The deception layer exists so analysts can *observe* evasive samples fully:
pinning the clock and presenting host-shaped MAC / CPUID / fingerprint
signals lets anti-sandbox samples drop their guard and release their
complete behavior trace. The isolation layer keeps the session contained.

```
pry -samples examples/sandbox/sample_data.json
```
